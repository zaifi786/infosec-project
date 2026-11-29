"""python -m unittest -v attacks.test_attacks   - every attack must succeed on its weak variant and fail on ours."""
import unittest

from attacks.simulate import ALL, run_all


class AttackTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.results = {o.id: o for o in run_all()}

    def test_every_attack_is_stopped_or_detected_by_our_code(self):
        for o in self.results.values():
            self.assertTrue(o.attack_stopped, f"{o.id} {o.title}: {o.real_result}")

    def test_every_executed_weak_variant_really_is_broken(self):
        for o in self.results.values():
            if o.weak_executed:
                self.assertTrue(o.attack_works_on_weak, f"{o.id} weak variant was not broken: {o.weak_result}")

    def test_all_ten_attacks_ran(self):
        self.assertEqual(len(self.results), len(ALL))
        self.assertEqual(sorted(self.results), sorted(f"A{i}" for i in range(1, 11)))

    def test_only_key_tagging_is_detection_rather_than_prevention(self):
        self.assertEqual({o.id for o in self.results.values() if o.status == "DETECTED"}, {"A5"})


if __name__ == "__main__":
    unittest.main()
