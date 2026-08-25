"""
Nexus Engine: Zero-Trust VPC Mesh Coordinator
Implements Headscale / WireGuard private overlay network management,
cryptographic node key generation, tenant subnet isolation, and zero-public-IP routing.
"""

from __future__ import annotations
import base64
import hashlib
import ipaddress
import secrets
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Tuple

from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives import serialization


class NodeRole(str, Enum):
    DATABASE_NODE = "DATABASE_NODE"
    COMPUTE_WORKER = "COMPUTE_WORKER"
    GATEWAY = "GATEWAY"
    ADMIN_BASTION = "ADMIN_BASTION"


@dataclass
class WireGuardKeyPair:
    private_key: str  # Base64 encoded 32-byte private key
    public_key: str   # Base64 encoded 32-byte public key
    preshared_key: str

    @classmethod
    def generate(cls) -> WireGuardKeyPair:
        """Generates cryptographic Curve25519 keypair for WireGuard tunnels."""
        priv = x25519.X25519PrivateKey.generate()
        pub = priv.public_key()
        
        priv_bytes = priv.private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption()
        )
        pub_bytes = pub.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw
        )
        psk_bytes = secrets.token_bytes(32)

        return cls(
            private_key=base64.b64encode(priv_bytes).decode('ascii'),
            public_key=base64.b64encode(pub_bytes).decode('ascii'),
            preshared_key=base64.b64encode(psk_bytes).decode('ascii')
        )


@dataclass
class MeshNode:
    node_id: str
    node_name: str
    tenant_id: str
    role: NodeRole
    virtual_ip: str  # e.g., "10.100.1.5"
    public_key: str
    listen_port: int = 51820
    is_active: bool = True
    created_at: float = field(default_factory=time.time)
    allowed_peers: Set[str] = field(default_factory=set)


@dataclass
class TenantVpcSubnet:
    tenant_id: str
    subnet_cidr: str  # e.g. "10.100.42.0/24"
    allocated_ips: Dict[str, str] = field(default_factory=dict)  # ip -> node_id
    next_ip_host: int = 2


class ZeroTrustMeshCoordinator:
    """
    Coordinates tenant-isolated WireGuard overlay networks (VPCs).
    Enforces strict network isolation: nodes in Tenant A cannot route packets
    to Tenant B unless explicit cryptographic VPC peering is approved.
    """

    def __init__(self, base_cidr: str = "10.100.0.0/16"):
        self.base_network = ipaddress.ip_network(base_cidr)
        self._tenant_subnets: Dict[str, TenantVpcSubnet] = {}
        self._nodes: Dict[str, MeshNode] = {}
        self._peerings: Set[Tuple[str, str]] = set()  # (tenant_a, tenant_b)
        self._subnet_index = 1

    def provision_tenant_vpc(self, tenant_id: str) -> TenantVpcSubnet:
        """Allocates an isolated /24 virtual subnet for a tenant."""
        if tenant_id in self._tenant_subnets:
            return self._tenant_subnets[tenant_id]

        # Deterministic / incremental subnet mapping: 10.100.<idx>.0/24
        idx = self._subnet_index
        self._subnet_index += 1
        subnet_cidr = f"10.100.{idx}.0/24"
        
        vpc = TenantVpcSubnet(tenant_id=tenant_id, subnet_cidr=subnet_cidr)
        self._tenant_subnets[tenant_id] = vpc
        return vpc

    def register_node(
        self,
        tenant_id: str,
        node_name: str,
        role: NodeRole = NodeRole.COMPUTE_WORKER,
        public_key: Optional[str] = None
    ) -> Tuple[MeshNode, WireGuardKeyPair]:
        """Registers a compute or database node into the tenant VPC."""
        vpc = self.provision_tenant_vpc(tenant_id)
        node_id = f"node_{secrets.token_hex(6)}"
        
        # Allocate private IP
        ip_parts = vpc.subnet_cidr.split("/")[0].split(".")
        ip_parts[3] = str(vpc.next_ip_host)
        vpc.next_ip_host += 1
        virtual_ip = ".".join(ip_parts)
        
        keypair = WireGuardKeyPair.generate()
        node_pubkey = public_key or keypair.public_key

        node = MeshNode(
            node_id=node_id,
            node_name=node_name,
            tenant_id=tenant_id,
            role=role,
            virtual_ip=virtual_ip,
            public_key=node_pubkey
        )
        
        vpc.allocated_ips[virtual_ip] = node_id
        self._nodes[node_id] = node
        return node, keypair

    def can_route(self, src_node_id: str, dst_virtual_ip: str) -> Tuple[bool, str]:
        """
        Evaluates whether src_node can route an encrypted packet to dst_virtual_ip.
        Enforces tenant isolation invariant and peering rules.
        """
        src_node = self._nodes.get(src_node_id)
        if not src_node or not src_node.is_active:
            return False, "Source node invalid or inactive"

        # Find target node
        dst_node = None
        for n in self._nodes.values():
            if n.virtual_ip == dst_virtual_ip and n.is_active:
                dst_node = n
                break

        if not dst_node:
            return False, "Destination virtual IP not found or inactive"

        # 1. Intra-tenant communication (Allowed by default)
        if src_node.tenant_id == dst_node.tenant_id:
            return True, "Intra-tenant VPC route authorized"

        # 2. Inter-tenant communication (Blocked unless peered)
        peering_key_1 = (src_node.tenant_id, dst_node.tenant_id)
        peering_key_2 = (dst_node.tenant_id, src_node.tenant_id)
        if peering_key_1 in self._peerings or peering_key_2 in self._peerings:
            return True, "Inter-tenant VPC Peering route authorized"

        return False, f"Cross-tenant isolation block: Tenant '{src_node.tenant_id}' cannot route to Tenant '{dst_node.tenant_id}'."

    def enable_vpc_peering(self, tenant_a: str, tenant_b: str) -> None:
        """Establishes private encrypted routing between two tenant VPCs."""
        self._peerings.add((tenant_a, tenant_b))

    def generate_wireguard_config(self, node_id: str) -> str:
        """Generates standard wg0.conf configuration for a node."""
        node = self._nodes.get(node_id)
        if not node:
            raise KeyError(f"Node {node_id} not found.")

        # Find peers in same tenant
        peer_configs = []
        for other_id, other_node in self._nodes.items():
            if other_id != node_id and other_node.tenant_id == node.tenant_id:
                peer_configs.append(f"""
[Peer]
# Node: {other_node.node_name} ({other_node.role.value})
PublicKey = {other_node.public_key}
AllowedIPs = {other_node.virtual_ip}/32
PersistentKeepalive = 25
""")

        config = f"""[Interface]
# Tenant: {node.tenant_id} | Node: {node.node_name}
Address = {node.virtual_ip}/24
ListenPort = {node.listen_port}

{''.join(peer_configs)}
"""
        return config
