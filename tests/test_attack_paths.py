import unittest
from app.modules.attack_paths import AttackGraph
class AttackGraphTests(unittest.TestCase):
 def test_shortest_path_prefers_low_cost(self):
  g=AttackGraph([{"id":"u","kind":"User","name":"u"},{"id":"g","kind":"Group","name":"g","high_privileged":True},{"id":"c","kind":"Computer","name":"c"}], [{"source":"u","target":"g","relation":"MemberOf"},{"source":"u","target":"c","relation":"Kerberoastable"},{"source":"c","target":"g","relation":"AdminTo"}])
  self.assertEqual([x["id"] for x in g.path("u","g")["nodes"]],["u","g"])
 def test_bottleneck(self):
  g=AttackGraph([{"id":"a"},{"id":"b"},{"id":"t","high_privileged":True}], [{"source":"a","target":"b","relation":"MemberOf"},{"source":"b","target":"t","relation":"AdminTo"}])
  self.assertEqual(g.bottlenecks(["a"],["t"])[0]["node"]["id"],"b")
if __name__ == '__main__': unittest.main()
