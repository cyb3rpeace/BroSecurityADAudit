import io,json,zipfile,unittest
from app.modules.attack_paths import parse_sharphound
class SharpHoundTests(unittest.TestCase):
 def test_parse_objects_and_membership(self):
  def blob(rows): return json.dumps({'data':rows}).encode()
  out=io.BytesIO()
  with zipfile.ZipFile(out,'w') as z:
   z.writestr('users.json',blob([{'ObjectIdentifier':'U1','Properties':{'name':'alice'},'memberof':['G1']}]))
   z.writestr('groups.json',blob([{'ObjectIdentifier':'G1','Properties':{'name':'Domain Admins'}}]))
  graph,stats=parse_sharphound(out.getvalue())
  self.assertEqual(stats['nodes'],2); self.assertEqual(graph.edges[0].relation,'MemberOf'); self.assertTrue(graph.nodes['G1'].high_privileged)
 def test_parse_domain_prefixed_files(self):
  def blob(rows): return json.dumps({'data':rows}).encode()
  out=io.BytesIO()
  with zipfile.ZipFile(out,'w') as z:
   z.writestr('corp_users.json',blob([{'ObjectIdentifier':'U1','Properties':{'name':'alice'}}]))
   z.writestr('corp_computers.json',blob([{'ObjectIdentifier':'C1','Properties':{'name':'ws01'}}]))
   z.writestr('corp_groups.json',blob([{'ObjectIdentifier':'G1','Properties':{'name':'Domain Admins'}}]))
   z.writestr('corp_domains.json',blob([{'ObjectIdentifier':'D1','Properties':{'name':'corp.local'}}]))
  graph,stats=parse_sharphound(out.getvalue())
  self.assertEqual(stats['nodes'],4)
  self.assertEqual(graph.nodes['C1'].kind,'Computer')
if __name__=='__main__': unittest.main()
