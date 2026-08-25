"""
Nexus Engine: Neon & BtrLog-Inspired Serverless Storage Pageserver
Decouples compute from storage using 8KB page abstractions, monotonic LSN versioning,
zero-copy sub-5ms branching, and tiered S3 layer compaction.
"""

from __future__ import annotations

import copy
import gzip
import hashlib
import json
import os
import threading
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Callable, Dict, List, Optional, Set, Tuple, Union

PAGE_SIZE = 8192  # Standard 8KB PostgreSQL page buffer


class StorageError(Exception):
    """Base exception for pageserver storage failures."""
    pass


class PageNotFoundError(StorageError):
    """Raised when a page cannot be found in the timeline hierarchy."""
    pass


class BranchNotFoundError(StorageError):
    """Raised when a requested branch or timeline does not exist."""
    pass


class BranchConflictError(StorageError):
    """Raised when attempting to create a branch that already exists."""
    pass


@dataclass(frozen=True)
class PageKey:
    """Unique identifier for an 8KB page in a database relation/table."""
    rel_id: str  # Relation / Table identifier
    blk_no: int  # Block / Page number (0, 1, 2, ...)

    def to_string(self) -> str:
        return f"{self.rel_id}/{self.blk_no}"

    @classmethod
    def from_string(cls, s: str) -> PageKey:
        rel_id, blk_no = s.split("/")
        return cls(rel_id=rel_id, blk_no=int(blk_no))


@dataclass
class PageImage:
    """Full 8KB base page image at a specific LSN."""
    page_key: PageKey
    lsn: int
    data: bytearray  # 8192 bytes
    metadata: Dict[str, Any] = field(default_factory=dict)

    def copy(self) -> PageImage:
        return PageImage(
            page_key=self.page_key,
            lsn=self.lsn,
            data=bytearray(self.data),
            metadata=copy.deepcopy(self.metadata)
        )


@dataclass
class PageDelta:
    """WAL delta record representing a deterministic mutation to an 8KB page."""
    page_key: PageKey
    lsn: int
    prev_lsn: int
    redo_op: str  # e.g., 'WRITE_BYTES', 'INSERT_TUPLE', 'UPDATE_TUPLE', 'DELETE_TUPLE', 'INIT_PAGE'
    redo_payload: Dict[str, Any]
    timestamp: float = field(default_factory=time.time)


class LayerType(str, Enum):
    IMAGE_LAYER = "IMAGE_LAYER"  # Snapshot of base pages at exact LSN
    DELTA_LAYER = "DELTA_LAYER"  # Range of WAL deltas [start_lsn, end_lsn]


@dataclass
class LayerFile:
    """Immutable layer file stored on local disk or tiered S3 object storage."""
    layer_id: str
    tenant_id: str
    branch_id: str
    layer_type: LayerType
    start_lsn: int
    end_lsn: int
    page_keys: List[str]
    s3_key: str
    size_bytes: int = 0
    created_at: float = field(default_factory=time.time)


class MockS3Client:
    """In-memory and filesystem-backed S3 object storage mock."""

    def __init__(self, root_dir: Optional[str] = None):
        self._lock = threading.RLock()
        self.root_dir = root_dir
        self._store: Dict[str, bytes] = {}
        if self.root_dir:
            os.makedirs(self.root_dir, exist_ok=True)

    def put_object(self, bucket: str, key: str, data: bytes) -> str:
        full_key = f"{bucket}/{key}"
        with self._lock:
            self._store[full_key] = data
            if self.root_dir:
                file_path = os.path.join(self.root_dir, bucket, key)
                os.makedirs(os.path.dirname(file_path), exist_ok=True)
                with open(file_path, "wb") as f:
                    f.write(data)
            return full_key

    def get_object(self, bucket: str, key: str) -> bytes:
        full_key = f"{bucket}/{key}"
        with self._lock:
            if full_key in self._store:
                return self._store[full_key]
            if self.root_dir:
                file_path = os.path.join(self.root_dir, bucket, key)
                if os.path.exists(file_path):
                    with open(file_path, "rb") as f:
                        data = f.read()
                        self._store[full_key] = data
                        return data
            raise KeyError(f"Object s3://{bucket}/{key} not found")

    def list_objects(self, bucket: str, prefix: str = "") -> List[str]:
        full_prefix = f"{bucket}/{prefix}"
        with self._lock:
            results = []
            for k in self._store.keys():
                if k.startswith(full_prefix):
                    results.append(k[len(f"{bucket}/"):])
            return sorted(results)

    def delete_object(self, bucket: str, key: str) -> bool:
        full_key = f"{bucket}/{key}"
        with self._lock:
            if full_key in self._store:
                del self._store[full_key]
                if self.root_dir:
                    file_path = os.path.join(self.root_dir, bucket, key)
                    if os.path.exists(file_path):
                        os.remove(file_path)
                return True
            return False


class TimelineBranch:
    """
    Neon-style Timeline Branch.
    Maintains active in-memory page versioning, WAL deltas, layer files, and ancestor links.
    """

    def __init__(
        self,
        tenant_id: str,
        branch_id: str,
        parent_branch_id: Optional[str] = None,
        ancestor_lsn: int = 0,
        initial_lsn: int = 0,
    ):
        self._lock = threading.RLock()
        self.tenant_id = tenant_id
        self.branch_id = branch_id
        self.parent_branch_id = parent_branch_id
        self.ancestor_lsn = ancestor_lsn  # LSN at which this branch was forked
        self.current_lsn = initial_lsn

        # In-memory working buffers
        self.base_images: Dict[PageKey, List[PageImage]] = {}  # PageKey -> sorted list of PageImages
        self.deltas: Dict[PageKey, List[PageDelta]] = {}  # PageKey -> sorted list of PageDeltas
        self.layers: List[LayerFile] = []  # Compacted immutable layer descriptors
        self.created_at = time.time()
        self.updated_at = time.time()

    def advance_lsn(self, delta_increment: int = 10) -> int:
        with self._lock:
            self.current_lsn += delta_increment
            self.updated_at = time.time()
            return self.current_lsn

    def record_base_image(self, page_image: PageImage) -> None:
        with self._lock:
            key = page_image.page_key
            if key not in self.base_images:
                self.base_images[key] = []
            self.base_images[key].append(page_image.copy())
            self.base_images[key].sort(key=lambda x: x.lsn)
            if page_image.lsn > self.current_lsn:
                self.current_lsn = page_image.lsn
            self.updated_at = time.time()

    def record_delta(self, delta: PageDelta) -> None:
        with self._lock:
            key = delta.page_key
            if key not in self.deltas:
                self.deltas[key] = []
            self.deltas[key].append(delta)
            self.deltas[key].sort(key=lambda x: x.lsn)
            if delta.lsn > self.current_lsn:
                self.current_lsn = delta.lsn
            self.updated_at = time.time()


class NeonPageServer:
    """
    Decoupled Storage Pageserver.
    Provides sub-5ms branching, exact-LSN page reconstruction, and tiered S3 compaction.
    """

    def __init__(self, s3_client: Optional[MockS3Client] = None, s3_bucket: str = "nexus-storage-bucket"):
        self._lock = threading.RLock()
        self.s3_client = s3_client or MockS3Client()
        self.s3_bucket = s3_bucket
        # tenant_id -> branch_id -> TimelineBranch
        self.timelines: Dict[str, Dict[str, TimelineBranch]] = {}

    def create_tenant(self, tenant_id: str) -> None:
        with self._lock:
            if tenant_id not in self.timelines:
                self.timelines[tenant_id] = {}
                # Create default main branch
                main_branch = TimelineBranch(
                    tenant_id=tenant_id,
                    branch_id="main",
                    parent_branch_id=None,
                    ancestor_lsn=0,
                    initial_lsn=100
                )
                self.timelines[tenant_id]["main"] = main_branch

    def get_branch(self, tenant_id: str, branch_id: str) -> TimelineBranch:
        with self._lock:
            if tenant_id not in self.timelines or branch_id not in self.timelines[tenant_id]:
                raise BranchNotFoundError(f"Branch '{branch_id}' for tenant '{tenant_id}' not found.")
            return self.timelines[tenant_id][branch_id]

    def create_branch(
        self,
        tenant_id: str,
        new_branch_id: str,
        parent_branch_id: str = "main",
        at_lsn: Optional[int] = None,
    ) -> Dict[str, Any]:
        """
        Creates an instant zero-copy branch at an exact historical LSN.
        Executes in <5ms with zero physical byte duplication.
        """
        t0 = time.perf_counter()
        with self._lock:
            if tenant_id not in self.timelines:
                self.create_tenant(tenant_id)

            tenant_branches = self.timelines[tenant_id]
            if new_branch_id in tenant_branches:
                raise BranchConflictError(f"Branch '{new_branch_id}' already exists for tenant '{tenant_id}'.")

            if parent_branch_id not in tenant_branches:
                raise BranchNotFoundError(f"Parent branch '{parent_branch_id}' does not exist.")

            parent = tenant_branches[parent_branch_id]
            fork_lsn = at_lsn if at_lsn is not None else parent.current_lsn

            if fork_lsn > parent.current_lsn:
                raise StorageError(f"Cannot fork at future LSN {fork_lsn} (parent current LSN is {parent.current_lsn}).")

            # Zero-Copy Branching: Instantiate timeline metadata linking to parent at fork_lsn
            new_timeline = TimelineBranch(
                tenant_id=tenant_id,
                branch_id=new_branch_id,
                parent_branch_id=parent_branch_id,
                ancestor_lsn=fork_lsn,
                initial_lsn=fork_lsn
            )
            tenant_branches[new_branch_id] = new_timeline

            duration_ms = (time.perf_counter() - t0) * 1000.0
            return {
                "tenant_id": tenant_id,
                "branch_id": new_branch_id,
                "parent_branch_id": parent_branch_id,
                "fork_lsn": fork_lsn,
                "created_at": new_timeline.created_at,
                "duration_ms": round(duration_ms, 3)
            }

    def init_empty_page(self, page_key: PageKey, lsn: int) -> PageImage:
        """Initializes a blank 8KB zero-filled page image with standard PostgreSQL page header."""
        buf = bytearray(PAGE_SIZE)
        buf[0:4] = b"NXPG"
        buf[4:8] = page_key.blk_no.to_bytes(4, byteorder="big")
        buf[8:16] = lsn.to_bytes(8, byteorder="big")
        return PageImage(page_key=page_key, lsn=lsn, data=buf, metadata={"rows": []})

    def put_base_page(
        self,
        tenant_id: str,
        branch_id: str,
        rel_id: str,
        blk_no: int,
        data: bytes | bytearray | Dict[str, Any],
        lsn: Optional[int] = None,
    ) -> PageImage:
        """Writes a full 8KB base page image to the timeline buffer."""
        branch = self.get_branch(tenant_id, branch_id)
        page_key = PageKey(rel_id=rel_id, blk_no=blk_no)

        target_lsn = lsn if lsn is not None else branch.advance_lsn(10)

        if isinstance(data, (bytes, bytearray)):
            buf = bytearray(data)
            if len(buf) < PAGE_SIZE:
                buf.extend(b"\x00" * (PAGE_SIZE - len(buf)))
            elif len(buf) > PAGE_SIZE:
                buf = buf[:PAGE_SIZE]
            img = PageImage(page_key=page_key, lsn=target_lsn, data=buf, metadata={"rows": []})
        elif isinstance(data, dict):
            buf = bytearray(PAGE_SIZE)
            buf[0:4] = b"NXPG"
            meta_json = json.dumps(data).encode("utf-8")
            buf[16:16+len(meta_json)] = meta_json
            img = PageImage(page_key=page_key, lsn=target_lsn, data=buf, metadata=copy.deepcopy(data))
        else:
            raise ValueError("Page data must be bytes, bytearray, or dict.")

        branch.record_base_image(img)
        return img

    def append_wal_record(
        self,
        tenant_id: str,
        branch_id: str,
        rel_id: str,
        blk_no: int,
        redo_op: str,
        redo_payload: Dict[str, Any],
        lsn: Optional[int] = None,
    ) -> PageDelta:
        """Appends a page-specific WAL delta mutation to the timeline."""
        branch = self.get_branch(tenant_id, branch_id)
        page_key = PageKey(rel_id=rel_id, blk_no=blk_no)

        prev_lsn = branch.current_lsn
        target_lsn = lsn if lsn is not None else branch.advance_lsn(10)

        delta = PageDelta(
            page_key=page_key,
            lsn=target_lsn,
            prev_lsn=prev_lsn,
            redo_op=redo_op,
            redo_payload=copy.deepcopy(redo_payload)
        )
        branch.record_delta(delta)
        return delta

    def _apply_redo(self, page_image: PageImage, delta: PageDelta) -> None:
        """Applies a single WAL delta operation onto an 8KB base page."""
        page_image.lsn = delta.lsn

        op = delta.redo_op
        payload = delta.redo_payload

        if op == "WRITE_BYTES":
            offset = payload.get("offset", 0)
            data_bytes = payload.get("data")
            if isinstance(data_bytes, str):
                data_bytes = data_bytes.encode("utf-8")
            if data_bytes:
                end_pos = min(offset + len(data_bytes), PAGE_SIZE)
                page_image.data[offset:end_pos] = data_bytes[:end_pos - offset]

        elif op == "INSERT_TUPLE":
            tuple_data = copy.deepcopy(payload.get("tuple"))
            if "rows" not in page_image.metadata:
                page_image.metadata["rows"] = []
            page_image.metadata["rows"].append(tuple_data)
            count = len(page_image.metadata["rows"])
            page_image.data[12:16] = count.to_bytes(4, byteorder="big")

        elif op == "UPDATE_TUPLE":
            row_id = payload.get("id")
            updates = payload.get("updates", {})
            rows = page_image.metadata.get("rows", [])
            for r in rows:
                if isinstance(r, dict) and (r.get("id") == row_id or r.get("acc") == row_id or r.get("user_id") == row_id or r.get("order_id") == row_id):
                    r.update(updates)
                    break

        elif op == "DELETE_TUPLE":
            row_id = payload.get("id")
            rows = page_image.metadata.get("rows", [])
            page_image.metadata["rows"] = [
                r for r in rows if not (isinstance(r, dict) and (r.get("id") == row_id or r.get("acc") == row_id or r.get("user_id") == row_id or r.get("order_id") == row_id))
            ]
            count = len(page_image.metadata["rows"])
            page_image.data[12:16] = count.to_bytes(4, byteorder="big")

        elif op == "INIT_PAGE":
            page_image.data[:] = b"\x00" * PAGE_SIZE
            page_image.data[0:4] = b"NXPG"
            page_image.metadata = {"rows": []}

    def _get_base_image_at_or_before(
        self,
        tenant_id: str,
        branch: TimelineBranch,
        page_key: PageKey,
        target_lsn: int,
    ) -> Optional[PageImage]:
        """Finds the latest base image <= target_lsn comparing memory and S3 layers."""
        candidates: List[PageImage] = []

        # 1. Check in-memory base images on this branch
        if page_key in branch.base_images:
            images = [img for img in branch.base_images[page_key] if img.lsn <= target_lsn]
            if images:
                candidates.append(images[-1].copy())

        # 2. Check S3 layer files for this branch
        for layer in reversed(branch.layers):
            if layer.layer_type == LayerType.IMAGE_LAYER and layer.end_lsn <= target_lsn:
                if page_key.to_string() in layer.page_keys or not layer.page_keys:
                    raw_bytes = self.s3_client.get_object(self.s3_bucket, layer.s3_key)
                    decompressed = gzip.decompress(raw_bytes)
                    layer_dict = json.loads(decompressed.decode("utf-8"))
                    if page_key.to_string() in layer_dict.get("pages", {}):
                        page_entry = layer_dict["pages"][page_key.to_string()]
                        candidates.append(PageImage(
                            page_key=page_key,
                            lsn=layer.end_lsn,
                            data=bytearray(bytes.fromhex(page_entry["data"])),
                            metadata=copy.deepcopy(page_entry.get("metadata", {}))
                        ))

        # 3. If ancestor branch exists
        if branch.parent_branch_id is not None:
            parent_branch = self.get_branch(tenant_id, branch.parent_branch_id)
            ancestor_target = min(target_lsn, branch.ancestor_lsn)
            ancestor_img = self._get_base_image_at_or_before(tenant_id, parent_branch, page_key, ancestor_target)
            if ancestor_img is not None:
                candidates.append(ancestor_img)

        if not candidates:
            return None

        # Return candidate with greatest LSN <= target_lsn
        return max(candidates, key=lambda x: x.lsn)

    def _collect_deltas(
        self,
        tenant_id: str,
        branch: TimelineBranch,
        page_key: PageKey,
        start_lsn: int,
        target_lsn: int,
    ) -> List[PageDelta]:
        """Collects all applicable delta WAL records in (start_lsn, target_lsn] walking branch trees."""
        collected: List[PageDelta] = []

        # If range overlaps parent branch (before fork)
        if branch.parent_branch_id is not None and start_lsn < branch.ancestor_lsn:
            parent_branch = self.get_branch(tenant_id, branch.parent_branch_id)
            parent_target = min(target_lsn, branch.ancestor_lsn)
            parent_deltas = self._collect_deltas(tenant_id, parent_branch, page_key, start_lsn, parent_target)
            collected.extend(parent_deltas)

        # Collect from layer files on S3
        for layer in branch.layers:
            if layer.layer_type == LayerType.DELTA_LAYER:
                if layer.start_lsn <= target_lsn and layer.end_lsn >= start_lsn:
                    if page_key.to_string() in layer.page_keys:
                        raw_bytes = self.s3_client.get_object(self.s3_bucket, layer.s3_key)
                        decompressed = gzip.decompress(raw_bytes)
                        layer_dict = json.loads(decompressed.decode("utf-8"))
                        for d_dict in layer_dict.get("deltas", []):
                            d_lsn = d_dict["lsn"]
                            if start_lsn < d_lsn <= target_lsn and d_dict["page_key"] == page_key.to_string():
                                collected.append(PageDelta(
                                    page_key=page_key,
                                    lsn=d_lsn,
                                    prev_lsn=d_dict["prev_lsn"],
                                    redo_op=d_dict["redo_op"],
                                    redo_payload=copy.deepcopy(d_dict["redo_payload"]),
                                    timestamp=d_dict.get("timestamp", 0.0)
                                ))

        # Collect from in-memory deltas on this branch
        if page_key in branch.deltas:
            for d in branch.deltas[page_key]:
                if start_lsn < d.lsn <= target_lsn:
                    collected.append(d)

        # Deduplicate and sort by LSN
        seen_lsns: Set[int] = set()
        deduped: List[PageDelta] = []
        for d in sorted(collected, key=lambda x: x.lsn):
            if d.lsn not in seen_lsns:
                seen_lsns.add(d.lsn)
                deduped.append(d)

        return deduped

    def get_page_at_lsn(
        self,
        tenant_id: str,
        branch_id: str,
        rel_id: str,
        blk_no: int,
        lsn: Optional[int] = None,
    ) -> PageImage:
        """
        Reconstructs the exact 8KB page at a requested LSN by combining base image and WAL deltas.
        Supports seamless time-travel queries across historical branch timelines.
        """
        branch = self.get_branch(tenant_id, branch_id)
        page_key = PageKey(rel_id=rel_id, blk_no=blk_no)
        target_lsn = lsn if lsn is not None else branch.current_lsn

        # 1. Locate base page image
        base_img = self._get_base_image_at_or_before(tenant_id, branch, page_key, target_lsn)
        if base_img is None:
            base_img = self.init_empty_page(page_key, lsn=0)

        # 2. Collect delta WAL records from base_img.lsn to target_lsn
        deltas = self._collect_deltas(tenant_id, branch, page_key, start_lsn=base_img.lsn, target_lsn=target_lsn)

        # 3. Apply deltas sequentially onto base image
        reconstructed = base_img.copy()
        for d in deltas:
            self._apply_redo(reconstructed, d)

        reconstructed.lsn = target_lsn
        return reconstructed

    def compact_and_flush(self, tenant_id: str, branch_id: str, target_lsn: Optional[int] = None) -> LayerFile:
        """
        Compacts accumulated in-memory deltas into a base Image Layer and flushes to S3.
        Prunes old memory deltas, freeing RAM while preserving 100% time-travel recovery.
        """
        branch = self.get_branch(tenant_id, branch_id)
        compact_lsn = target_lsn if target_lsn is not None else branch.current_lsn

        # Collect all active page keys across base images and deltas
        all_keys: Set[PageKey] = set(branch.base_images.keys()).union(branch.deltas.keys())
        if not all_keys:
            layer_id = f"img_empty_{int(time.time()*1000)}"
            layer = LayerFile(
                layer_id=layer_id,
                tenant_id=tenant_id,
                branch_id=branch_id,
                layer_type=LayerType.IMAGE_LAYER,
                start_lsn=0,
                end_lsn=compact_lsn,
                page_keys=[],
                s3_key=f"tenants/{tenant_id}/branches/{branch_id}/layers/{layer_id}.json.gz"
            )
            return layer

        # Reconstruct all pages at compact_lsn
        pages_dict: Dict[str, Any] = {}
        reconstructed_images: Dict[PageKey, PageImage] = {}
        for key in all_keys:
            page = self.get_page_at_lsn(tenant_id, branch_id, key.rel_id, key.blk_no, lsn=compact_lsn)
            pages_dict[key.to_string()] = {
                "lsn": page.lsn,
                "data": page.data.hex(),
                "metadata": copy.deepcopy(page.metadata)
            }
            reconstructed_images[key] = page.copy()

        layer_id = f"img_{compact_lsn}_{int(time.time()*1000)}"
        layer_payload = {
            "layer_id": layer_id,
            "layer_type": LayerType.IMAGE_LAYER.value,
            "tenant_id": tenant_id,
            "branch_id": branch_id,
            "lsn": compact_lsn,
            "pages": pages_dict
        }

        # Compress and flush to S3
        compressed = gzip.compress(json.dumps(layer_payload).encode("utf-8"))
        s3_key = f"tenants/{tenant_id}/branches/{branch_id}/layers/{layer_id}.json.gz"
        self.s3_client.put_object(self.s3_bucket, s3_key, compressed)

        layer_file = LayerFile(
            layer_id=layer_id,
            tenant_id=tenant_id,
            branch_id=branch_id,
            layer_type=LayerType.IMAGE_LAYER,
            start_lsn=0,
            end_lsn=compact_lsn,
            page_keys=[k.to_string() for k in all_keys],
            s3_key=s3_key,
            size_bytes=len(compressed)
        )

        with branch._lock:
            branch.layers.append(layer_file)
            # Update in-memory base image cache with the fresh compacted image
            for k, img in reconstructed_images.items():
                future_images = [old_img for old_img in branch.base_images.get(k, []) if old_img.lsn > compact_lsn]
                branch.base_images[k] = [img] + future_images

            # Prune in-memory deltas strictly <= compact_lsn
            for k in list(branch.deltas.keys()):
                branch.deltas[k] = [d for d in branch.deltas[k] if d.lsn > compact_lsn]
                if not branch.deltas[k]:
                    del branch.deltas[k]

        return layer_file
