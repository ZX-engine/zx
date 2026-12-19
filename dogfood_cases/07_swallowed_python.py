class TransactionStore:
    def commit(self):
        raise RuntimeError("simulated storage failure")


def publish(store: TransactionStore) -> None:
    try:
        store.commit()
    except Exception:
        # DELIBERATE DEFECT: a failed durable commit is silently swallowed.
        pass
