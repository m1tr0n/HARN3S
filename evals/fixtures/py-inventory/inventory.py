"""Stock counts per item."""


class Inventory:
    def __init__(self):
        self._stock = {}

    def add(self, item, qty):
        if qty <= 0:
            raise ValueError(f"quantity must be positive, got {qty}")
        self._stock[item] = self._stock.get(item, 0) + qty

    def remove(self, item, qty):
        if qty <= 0:
            raise ValueError(f"quantity must be positive, got {qty}")
        have = self._stock.get(item, 0)
        if qty > have:
            raise ValueError(f"only {have} {item} in stock, cannot remove {qty}")
        self._stock[item] = have - qty

    def count(self, item):
        return self._stock.get(item, 0)
