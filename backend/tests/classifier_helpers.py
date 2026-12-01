class FakeClassifier:
    """Stands in for ClassificationService.resolve_categories, recording each call."""

    def __init__(self, result=None, error=None):
        self.calls = []
        self.result = result or {}
        self.error = error

    async def resolve_categories(self, db, domains):
        self.calls.append(list(domains))
        if self.error:
            raise self.error
        return self.result
