import asyncio, unittest
from unittest.mock import AsyncMock, patch
from app.modules.attack_paths import AttackGraph, MemgraphStore
class MemgraphContractTests(unittest.TestCase):
 def test_bulk_query_contract(self):
  g=AttackGraph([{'id':'u','kind':'User','name':'alice'},{'id':'g','kind':'Group','name':'Domain Admins','high_privileged':True}],[{'source':'u','target':'g','relation':'MemberOf'}])
  self.assertEqual(g.path('u','g')['hops'],1)
 def test_health_failure_is_safe(self):
  async def run():
   with patch('app.modules.attack_paths.MemgraphStore._driver', new=AsyncMock(side_effect=RuntimeError('down'))):
    from app.modules.attack_paths import memgraph_health
    self.assertFalse(await memgraph_health())
  asyncio.run(run())
if __name__ == '__main__': unittest.main()
