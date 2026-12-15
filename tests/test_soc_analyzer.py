import sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"src"))
from soc_analyzer import analyze
class Tests(unittest.TestCase):
 def test_brute_force(self): self.assertIn("BRUTE_FORCE",[x["id"] for x in analyze([{"event_type":"auth_failure","src_ip":"10.0.0.1"} for _ in range(5)])])
 def test_port_scan(self): self.assertIn("PORT_SCAN",[x["id"] for x in analyze([{"event_type":"connection_attempt","src_ip":"10.0.0.2","dest_port":p} for p in range(1,9)])])
 def test_outbound(self): self.assertIn("HIGH_OUTBOUND_VOLUME",[x["id"] for x in analyze([{"event_type":"outbound_transfer","src_ip":"10.0.0.3","bytes_out":6000000}])])
 def test_process(self): self.assertIn("SUSPICIOUS_PROCESS",[x["id"] for x in analyze([{"process":"powershell-encoded"}])])
 def test_ioc(self): self.assertIn("THREAT_INTEL_MATCH",[x["id"] for x in analyze([{"dest_ip":"203.0.113.66"}])])
if __name__=="__main__": unittest.main()
