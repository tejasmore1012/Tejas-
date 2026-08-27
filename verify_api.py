import urllib.request
import json
import sys

def test_api():
    print("Verifying Flask API server endpoints...")
    
    # 1. Test /api/model-info
    try:
        req = urllib.request.urlopen("http://127.0.0.1:5000/api/model-info")
        data = json.loads(req.read().decode('utf-8'))
        
        assert "type" in data, "Missing 'type' in model info"
        assert "feature_importances" in data, "Missing 'feature_importances' in model info"
        assert len(data["classes"]) == 6, "Incorrect class count in model info"
        print("[OK] /api/model-info endpoint verified successfully.")
    except Exception as e:
        print(f"[FAIL] /api/model-info verification failed: {e}")
        sys.exit(1)
        
    # 2. Test /api/analyze for ARM sample
    try:
        req = urllib.request.urlopen("http://127.0.0.1:5000/api/analyze?sample=arm_crypto_firmware.elf")
        data = json.loads(req.read().decode('utf-8'))
        
        assert "metadata" in data, "Missing 'metadata' in report"
        assert data["metadata"]["arch"] == "arm", "Incorrect architecture parsed"
        
        assert "entropy" in data, "Missing 'entropy' in report"
        assert len(data["entropy"]) > 0, "Empty entropy array"
        
        assert "constants" in data, "Missing 'constants' in report"
        # Verify AES S-Box constant is found
        constant_names = [c["name"] for c in data["constants"]]
        assert "AES S-Box" in constant_names, "AES S-Box constant not detected"
        assert "SHA-256 Round Constants (K)" in constant_names, "SHA-256 Round Constants not detected"
        
        assert "functions" in data, "Missing 'functions' in report"
        func_classes = [f["predicted_class"] for f in data["functions"]]
        assert "AES" in func_classes, "AES function not classified"
        assert "SHA-256" in func_classes, "SHA-256 function not classified"
        
        # Verify disassembly exists
        aes_func = [f for f in data["functions"] if f["predicted_class"] == "AES"][0]
        assert len(aes_func["disassembly"]) > 0, "No instructions disassembled in AES function"
        
        assert "protocols" in data, "Missing 'protocols' in report"
        protocol_names = [p["name"] for p in data["protocols"]]
        assert "TLS 1.2 / 1.3 Handshake & Tunnel" in protocol_names, "TLS protocol not reconstructed"
        
        print("[OK] /api/analyze (ARM sample) verified successfully.")
    except Exception as e:
        print(f"[FAIL] /api/analyze (ARM sample) verification failed: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)
        
    # 3. Test /api/analyze for MIPS sample
    try:
        req = urllib.request.urlopen("http://127.0.0.1:5000/api/analyze?sample=mips_router_firmware.elf")
        data = json.loads(req.read().decode('utf-8'))
        
        assert data["metadata"]["arch"] == "mips", "Incorrect MIPS architecture parsed"
        constant_names = [c["name"] for c in data["constants"]]
        assert "ChaCha20 State Signature" in constant_names, "ChaCha20 constant not detected"
        
        func_classes = [f["predicted_class"] for f in data["functions"]]
        assert "ChaCha20" in func_classes, "ChaCha20 function not classified"
        
        protocol_names = [p["name"] for p in data["protocols"]]
        assert "SSHv2 Connection Flow" in protocol_names or "WireGuard VPN Protocol" in protocol_names, "MIPS crypto protocols not reconstructed"
        
        print("[OK] /api/analyze (MIPS sample) verified successfully.")
    except Exception as e:
        print(f"[FAIL] /api/analyze (MIPS sample) verification failed: {e}")
        sys.exit(1)

    print("\nAll Flask API endpoints verified successfully! Backend-Frontend contract is robust.")

if __name__ == "__main__":
    test_api()
