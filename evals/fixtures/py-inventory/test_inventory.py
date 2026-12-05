import unittest

from inventory import Inventory


class InventoryTest(unittest.TestCase):
    def test_add_and_count(self):
        inv = Inventory()
        inv.add("apple", 3)
        inv.add("apple", 2)
        self.assertEqual(inv.count("apple"), 5)
        self.assertEqual(inv.count("pear"), 0)

    def test_remove(self):
        inv = Inventory()
        inv.add("apple", 3)
        inv.remove("apple", 2)
        self.assertEqual(inv.count("apple"), 1)


if __name__ == "__main__":
    unittest.main()
