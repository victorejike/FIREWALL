import unittest
from middleware.rate_limiter import SlidingRateLimiter


class RateLimiterTests(unittest.TestCase):
    def test_sliding_window_resets_and_prunes_stale_entries(self):
        limiter = SlidingRateLimiter(window_ms=1000)
        self.assertTrue(limiter.allow("ssh", "10.0.0.1", 2, 100))
        self.assertTrue(limiter.allow("ssh", "10.0.0.1", 2, 500))
        self.assertFalse(limiter.allow("ssh", "10.0.0.1", 2, 700))

        # After sliding window elapses beyond 1100ms, old hit at 100ms expires
        self.assertTrue(limiter.allow("ssh", "10.0.0.1", 2, 1150))
        removed = limiter.prune_stale(now_ms=5000)
        self.assertEqual(removed, 1)
        self.assertEqual(limiter.tracked_key_count(), 0)


if __name__ == "__main__":
    unittest.main()
