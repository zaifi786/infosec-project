"""
In-memory stores behind small interfaces. The database step replaces these
with SQLite-backed classes that have the same methods.
"""
from __future__ import annotations

import random
import threading
import time
from collections import defaultdict, deque
from typing import Callable, Deque, Dict, List

from werkzeug.security import check_password_hash, generate_password_hash

import blindsig as bs


class StudentStore:
    """In-memory student accounts (id + salted scrypt hash). Same API as SqliteStudentStore."""

    def __init__(self) -> None:
        self._hashes: Dict[str, str] = {}
        # verified against when the id is unknown, so response time does not
        # reveal which student ids exist
        self._dummy = generate_password_hash("dummy-password", method="scrypt")

    def add(self, student_id: str, password: str, overwrite: bool = False) -> None:
        if student_id in self._hashes and not overwrite:
            raise ValueError("student already exists")
        self._hashes[student_id] = generate_password_hash(password, method="scrypt")

    def verify(self, student_id: str, password: str) -> bool:
        stored = self._hashes.get(student_id)
        ok = check_password_hash(stored or self._dummy, password)
        return bool(stored) and ok

    def exists(self, student_id: str) -> bool:
        return student_id in self._hashes

    def remove(self, student_id: str) -> bool:
        return self._hashes.pop(student_id, None) is not None

    def ids(self) -> List[str]:
        return sorted(self._hashes)

    def count(self) -> int:
        return len(self._hashes)


class BallotBox:
    """
    In-memory accepted anonymous feedback + spent tokens. Stores NO timestamp and returns
    items in random order, so arrival order/time cannot be matched against the dean's signing log.
    Same API as SqliteBallotBox.
    """

    def __init__(self) -> None:
        self._items: Dict[str, List[dict]] = defaultdict(list)
        self._spent: set = set()
        self._lock = threading.Lock()

    def cast(self, receipt, text: str) -> None:
        with self._lock:
            if receipt.token_id in self._spent:
                raise bs.TokenSpent("this signed message was already submitted")
            self._spent.add(receipt.token_id)
            self._items[receipt.survey_id].append({"receipt": receipt.token_id, "text": text})

    def list(self, survey_id: str) -> List[dict]:
        with self._lock:
            items = list(self._items[survey_id])
        random.SystemRandom().shuffle(items)
        return items

    def count(self, survey_id: str) -> int:
        with self._lock:
            return len(self._items[survey_id])

    def spent_count(self) -> int:
        with self._lock:
            return len(self._spent)

    def dump(self) -> str:
        with self._lock:
            return repr(dict(self._items)) + repr(sorted(self._spent))


class RateLimiter:
    """Sliding-window limiter for failed logins (brute-force protection)."""

    def __init__(self, max_events: int = 5, window: float = 300.0,
                 clock: Callable[[], float] = time.monotonic):
        self.max_events, self.window, self.clock = max_events, window, clock
        self._events: Dict[str, Deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def _prune(self, key: str) -> Deque[float]:
        q, now = self._events[key], self.clock()
        while q and now - q[0] > self.window:
            q.popleft()
        return q

    def retry_after(self, key: str) -> int:
        """Seconds until allowed again (0 = allowed now)."""
        with self._lock:
            q = self._prune(key)
            if len(q) < self.max_events:
                return 0
            return int(self.window - (self.clock() - q[0])) + 1

    def hit(self, key: str) -> None:
        with self._lock:
            self._prune(key).append(self.clock())

    def reset(self, key: str) -> None:
        with self._lock:
            self._events.pop(key, None)
