import unittest
from aggregator import is_valid_ipv4, extract_ips

class TestThreatIntelAggregator(unittest.TestCase):

    def test_ipv4_validation(self):
        """Test the IP validation and private/loopback filtering."""
        # Valid public IPs
        self.assertTrue(is_valid_ipv4("104.21.43.12"))
        self.assertTrue(is_valid_ipv4("8.8.8.8"))
        
        # Invalid strings
        self.assertFalse(is_valid_ipv4("999.999.999.999"))
        self.assertFalse(is_valid_ipv4("not_an_ip"))
        
        # Private/Loopback/Multicast IPs (Should be False because we don't block them globally)
        self.assertFalse(is_valid_ipv4("127.0.0.1"))
        self.assertFalse(is_valid_ipv4("192.168.1.5"))
        self.assertFalse(is_valid_ipv4("10.0.0.2"))
        self.assertFalse(is_valid_ipv4("172.16.0.5"))

    def test_ip_extraction(self):
        """Test regex extraction of IPs from messy text."""
        messy_text = """
        # Spamhaus Drop List
        192.0.2.1 ; Malicious Actor
        We also found 203.0.113.5 in the logs.
        This is a false positive: 123.456.789.000
        """
        
        extracted = extract_ips(messy_text)
        
        self.assertIn("192.0.2.1", extracted)
        self.assertIn("203.0.113.5", extracted)

if __name__ == "__main__":
    print("Initiating ThreatIntel Pipeline Unit Tests...")
    unittest.main(verbosity=2)
