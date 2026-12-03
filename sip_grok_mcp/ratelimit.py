import threading
import time
from collections import defaultdict, deque

_lock = threading.Lock()
_hits: dict = defaultdict(deque)


def allow(token_id: str, per_min: int) -> bool:
    now = time.monotonic()
    with _lock:
        q = _hits[token_id]
        while q and now - q[0] >= 60:
            q.popleft()
        if len(q) >= per_min:
            return False
        q.append(now)
        return True


def reset() -> None:
    with _lock:
        _hits.clear()
