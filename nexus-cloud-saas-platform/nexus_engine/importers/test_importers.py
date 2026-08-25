#!/usr/bin/env python3
"""
Unit Tests for Supabase Migration Importer
"""

import unittest
from nexus_engine.importers.supabase_importer import SupabaseImporter


class TestSupabaseImporter(unittest.TestCase):

    def setUp(self):
        self.importer = SupabaseImporter(target_tenant_id="imported_org_1")
        self.sample_supabase_dump = """
        -- Supabase Database Dump
        CREATE EXTENSION IF NOT EXISTS "uuid-ossp";
        CREATE EXTENSION IF NOT EXISTS "pgcrypto";
        SET check_function_bodies = false;

        CREATE TABLE public.profiles (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            username text UNIQUE NOT NULL,
            email text NOT NULL,
            created_at timestamptz DEFAULT now()
        );

        CREATE TABLE public.orders (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            tenant_id text NOT NULL,
            amount_cents integer NOT NULL,
            status text DEFAULT 'pending'
        );

        ALTER TABLE public.profiles ENABLE ROW LEVEL SECURITY;

        CREATE POLICY "Users can read own profile" ON public.profiles
            FOR SELECT USING (auth.uid() = id);
        """

    def test_schema_parsing_and_type_normalization(self):
        plan = self.importer.parse_supabase_schema(self.sample_supabase_dump)
        self.assertEqual(len(plan.tables), 2)
        
        # Verify profiles table received auto-injected tenant_id
        profiles_tbl = next(t for t in plan.tables if t.table_name == "profiles")
        self.assertTrue(profiles_tbl.has_tenant_id)
        self.assertIn("tenant_id TEXT NOT NULL", profiles_tbl.converted_sql)
        self.assertIn("TIMESTAMP", profiles_tbl.converted_sql)

        # Verify orders table retained existing tenant_id
        orders_tbl = next(t for t in plan.tables if t.table_name == "orders")
        self.assertTrue(orders_tbl.has_tenant_id)

    def test_rls_policy_conversion(self):
        plan = self.importer.parse_supabase_schema(self.sample_supabase_dump)
        self.assertEqual(len(plan.converted_policies), 1)
        
        pol = plan.converted_policies[0]
        self.assertEqual(pol["table_name"], "profiles")
        self.assertIn("permit", pol["cedar_equivalent"])
        self.assertIn("imported_org_1", pol["cedar_equivalent"])


if __name__ == "__main__":
    unittest.main()
