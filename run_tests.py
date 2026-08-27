import unittest
import os
import sys

# Ensure current directory is in python path
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

from core.parser import BinaryParser
from core.entropy import EntropyAnalyzer
from core.constants import CryptoConstantScanner
from core.disassembler import CapstoneDisassembler
from core.classifier import CryptoClassifier
from core.protocol import ProtocolReconstructor

class TestCryptoAnalyzer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Verify sample binaries exist
        cls.arm_path = "data/arm_crypto_firmware.elf"
        cls.mips_path = "data/mips_router_firmware.elf"
        cls.x86_path = "data/x86_security_module.elf"
        
        if not os.path.exists(cls.arm_path):
            raise FileNotFoundError("Run generate_samples.py first.")

    def test_parser(self):
        # Test ARM ELF Parser
        parser_arm = BinaryParser(self.arm_path)
        self.assertEqual(parser_arm.format, "ELF")
        self.assertEqual(parser_arm.arch, "arm")
        self.assertEqual(parser_arm.endian, "little")
        self.assertEqual(parser_arm.bits, 32)
        
        # Test MIPS ELF Parser
        parser_mips = BinaryParser(self.mips_path)
        self.assertEqual(parser_mips.format, "ELF")
        self.assertEqual(parser_mips.arch, "mips")
        self.assertEqual(parser_mips.endian, "big")
        
        # Test x86 ELF Parser
        parser_x86 = BinaryParser(self.x86_path)
        self.assertEqual(parser_x86.format, "ELF")
        self.assertEqual(parser_x86.arch, "x86")

    def test_entropy(self):
        # Simple test on dummy data
        data = b"\x00" * 100 + b"".join(bytes([i]) for i in range(256))
        analyzer = EntropyAnalyzer(data)
        
        # Entropy of pure zeroes should be 0
        self.assertEqual(analyzer.calculate_entropy(b"\x00" * 10), 0.0)
        
        # Entropy of all unique bytes should be 8.0
        self.assertAlmostEqual(analyzer.calculate_entropy(bytes(range(256))), 8.0)
        
        # Sliding entropy
        points = analyzer.get_sliding_entropy(window_size=64, step_size=16)
        self.assertTrue(len(points) > 0)
        self.assertTrue(all(0.0 <= p["entropy"] <= 8.0 for p in points))

    def test_constants_scanner(self):
        scanner = CryptoConstantScanner()
        
        # S-box bytes
        aes_sbox = bytes([
            0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
            0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0
        ])
        
        dummy_data = b"AAA" + aes_sbox + b"BBB"
        matches = scanner.scan_binary(dummy_data)
        
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0]["name"], "AES S-Box")
        self.assertEqual(matches[0]["offset"], 3)

    def test_disassembler(self):
        # x86 disassembler test
        dis = CapstoneDisassembler(arch="x86", bits=32)
        code = b"\x55\x89\xe5\x31\xc0\xc3" # push ebp; mov ebp, esp; xor eax, eax; ret
        
        insts = dis.disassemble(code)
        self.assertTrue(len(insts) >= 4)
        
        categories = [insn["category"] for insn in insts]
        self.assertIn("MEMORY", categories) # push
        self.assertIn("XOR", categories)    # xor
        self.assertIn("BRANCH", categories) # ret
        
        feats = dis.get_features_from_instructions(insts)
        self.assertEqual(feats["total_instructions"], len(insts))
        self.assertTrue(feats["pct_xor"] > 0)

    def test_classifier(self):
        clf = CryptoClassifier()
        self.assertIsNotNone(clf.model)
        
        # Test predict with mock features resembling AES
        aes_mock_feats = {
            "total_instructions": 100,
            "pct_xor": 0.08,
            "pct_shift": 0.04,
            "pct_arith": 0.12,
            "pct_logic": 0.06,
            "pct_mem": 0.52,
            "pct_branch": 0.08,
            "loop_count": 2,
            "instruction_diversity": 0.35,
            "has_constants": 1,
            "entropy_mean": 6.5
        }
        
        pred_class, conf, probs = clf.predict(aes_mock_feats)
        self.assertEqual(pred_class, "AES")
        self.assertTrue(probs["AES"] > probs["Non-Cryptographic"])

    def test_protocol_reconstructor(self):
        recon = ProtocolReconstructor()
        
        # Primitives found: AES, SHA-256
        detected = ["AES", "SHA-256"]
        protocols = recon.reconstruct(detected)
        
        # WPA2 should match with higher confidence since it only requires AES and SHA-256
        # whereas TLS requires RSA as well
        self.assertTrue(len(protocols) > 0)
        self.assertEqual(protocols[0]["name"], "WPA2 / WPA3 Wi-Fi Auth")
        
        # Let's add RSA
        detected.append("RSA (Bignum)")
        protocols_new = recon.reconstruct(detected)
        self.assertEqual(protocols_new[0]["name"], "TLS 1.2 / 1.3 Handshake & Tunnel")

if __name__ == "__main__":
    unittest.main()
