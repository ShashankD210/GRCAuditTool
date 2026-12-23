import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..', 'src')))
import grc_audit


class MacOSLocalAccountInventoryTests(unittest.TestCase):
    def test_inventory_reports_uid_500_and_above_and_direct_admins(self):
        with patch.object(grc_audit, 'run', side_effect=[
            (0, 'root 0\n_daemon 1\nalice 501\nbob 502\n_shared 503', ''),
            (0, 'GroupMembership: root alice\n', ''),
        ]):
            status, detail = grc_audit.macos_local_account_inventory()
        self.assertEqual(status, grc_audit.INFO)
        self.assertIn('Local directory records with UID >= 500: 3', detail)
        self.assertIn('_shared (UID 503), alice (UID 501), bob (UID 502)', detail)
        self.assertIn('not a human-account classification', detail)
        self.assertIn('Direct admin-group members: 2 (alice, root)', detail)

    def test_unreadable_directory_evidence_is_manual(self):
        with patch.object(grc_audit, 'run', side_effect=[
            (1, '', 'permission denied'),
            (0, 'GroupMembership: root', ''),
        ]):
            status, _ = grc_audit.macos_local_account_inventory()
        self.assertEqual(status, grc_audit.MANUAL)

    def test_missing_group_membership_attribute_is_manual(self):
        with patch.object(grc_audit, 'run', side_effect=[
            (0, 'alice 501', ''),
            (0, 'PrimaryGroupID: 80', ''),
        ]):
            status, _ = grc_audit.macos_local_account_inventory()
        self.assertEqual(status, grc_audit.MANUAL)

    def test_registry_adds_context_only_inventory_check(self):
        check = next(check for check in grc_audit.MACOS_CHECKS if check.control_id == 'ACC-08')
        with patch.object(grc_audit, 'run', side_effect=[(0, 'alice 501', ''), (0, 'GroupMembership: alice', '')]):
            result = check.run()
        self.assertEqual(result['status'], grc_audit.INFO)
        self.assertEqual(result['benchmark'], {})


if __name__ == '__main__':
    unittest.main()