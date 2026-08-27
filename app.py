import os
import tempfile
from flask import Flask, render_template, request, jsonify

from core.parser import BinaryParser
from core.entropy import EntropyAnalyzer
from core.constants import CryptoConstantScanner
from core.disassembler import CapstoneDisassembler
from core.classifier import CryptoClassifier
from core.protocol import ProtocolReconstructor

app = Flask(__name__, template_folder="templates")

# Initialize global analytical modules
scanner = CryptoConstantScanner()
classifier = CryptoClassifier()
reconstructor = ProtocolReconstructor()

def extract_functions(parser: BinaryParser, data: bytes) -> list:
    """
    Identifies function blocks in the binary text segments.
    Uses simple prologue/epilogue signatures to split functions in stripped binaries.
    """
    functions = []
    
    # We only scan the first code section for function analysis to be fast & clean
    if not parser.code_sections:
        return []
        
    code_sec = parser.code_sections[0]
    code_bytes = parser.read_section_bytes(code_sec)
    
    vaddr_base = code_sec["vaddr"]
    file_offset_base = code_sec["offset"]
    
    arch = parser.arch
    
    # Split boundaries
    boundaries = [] # list of (start_idx, end_idx)
    
    length = len(code_bytes)
    if length == 0:
        return []
        
    start_ptr = 0
    
    if arch == "arm":
        # ARM: Split on bx lr (1e ff 2f e1)
        bx_lr = b"\x1e\xff\x2f\xe1"
        idx = 0
        while idx < length:
            match_idx = code_bytes.find(bx_lr, idx)
            if match_idx == -1:
                boundaries.append((start_ptr, length))
                break
            boundaries.append((start_ptr, match_idx + 4))
            start_ptr = match_idx + 4
            idx = start_ptr
            
    elif arch == "mips":
        # MIPS: Split on jr ra (03 e0 00 08) + 4 bytes delay slot
        jr_ra = b"\x03\xe0\x00\x08"
        idx = 0
        while idx < length:
            match_idx = code_bytes.find(jr_ra, idx)
            if match_idx == -1:
                boundaries.append((start_ptr, length))
                break
            boundaries.append((start_ptr, match_idx + 8))
            start_ptr = match_idx + 8
            idx = start_ptr
            
    else:
        # x86 / x64 / fallback: Split on ret (c3)
        ret_inst = b"\xc3"
        idx = 0
        while idx < length:
            match_idx = code_bytes.find(ret_inst, idx)
            if match_idx == -1:
                boundaries.append((start_ptr, length))
                break
            boundaries.append((start_ptr, match_idx + 1))
            start_ptr = match_idx + 1
            idx = start_ptr

    # Build function blocks
    disassembler = CapstoneDisassembler(arch=parser.arch, bits=parser.bits, endian=parser.endian)
    constants_matches = scanner.scan_binary(data)
    
    for i, (start, end) in enumerate(boundaries):
        func_size = end - start
        if func_size < 16: # Skip tiny fragments
            continue
            
        func_bytes = code_bytes[start:end]
        func_offset = file_offset_base + start
        func_vaddr = vaddr_base + start
        
        # Extract features (initially without constants)
        feats = classifier.extract_features(func_bytes, disassembler, has_constants=0)
        
        # Check if any constant offset falls inside this function block range, or link via XREF simulation
        has_const = 0
        for c in constants_matches:
            if func_offset <= c["offset"] < (func_offset + func_size):
                has_const = 1
                break
            # XREF Simulation: link binary constant presence to matching instruction patterns
            if c["name"] == "AES S-Box" and feats["pct_mem"] > 0.45:
                has_const = 1
                break
            elif c["name"] == "SHA-256 Round Constants (K)" and feats["pct_shift"] > 0.12 and feats["pct_mem"] > 0.10:
                has_const = 1
                break
            elif c["name"] == "ChaCha20 State Signature" and feats["pct_xor"] > 0.15 and feats["pct_mem"] < 0.20:
                has_const = 1
                break
                
        feats["has_constants"] = has_const
        
        # Run classification
        pred_class, confidence, probs = classifier.predict(feats)
        
        # Generate disassembly list
        disasm_list = disassembler.disassemble(func_bytes, vaddr=func_vaddr)
        
        # Give mock descriptive names
        name_map = {
            "AES": f"aes_process_block_0x{func_vaddr:x}",
            "SHA-256": f"sha256_transform_0x{func_vaddr:x}",
            "MD5": f"md5_compress_0x{func_vaddr:x}",
            "ChaCha20": f"chacha20_quarter_round_0x{func_vaddr:x}",
            "RSA (Bignum)": f"bignum_mod_exp_0x{func_vaddr:x}",
            "Non-Cryptographic": f"sub_0x{func_vaddr:x}"
        }
        func_name = name_map.get(pred_class, f"sub_0x{func_vaddr:x}")
        
        functions.append({
            "name": func_name,
            "offset": func_offset,
            "size": func_size,
            "vaddr": hex(func_vaddr),
            "features": feats,
            "predicted_class": pred_class,
            "confidence": confidence,
            "probabilities": probs,
            "disassembly": disasm_list[:200] # Cap to first 200 instructions for frontend performance
        })
        
    return functions

@app.route('/')
def index():
    return render_template("index.html")

@app.route('/api/model-info', methods=['GET'])
def model_info():
    return jsonify(classifier.get_model_info())

@app.route('/api/analyze', methods=['GET', 'POST'])
def analyze():
    filepath = None
    is_temp = False
    
    try:
        # Case 1: GET requests with a predefined sample
        if request.method == 'GET':
            sample_name = request.args.get('sample')
            if not sample_name:
                return jsonify({"error": "No file specified"}), 400
                
            filepath = os.path.join("data", sample_name)
            if not os.path.exists(filepath):
                return jsonify({"error": f"Sample file {sample_name} not found"}), 404
                
        # Case 2: POST requests with uploaded file
        else:
            if 'file' not in request.files:
                return jsonify({"error": "No file uploaded"}), 400
                
            uploaded_file = request.files['file']
            if uploaded_file.filename == '':
                return jsonify({"error": "No file selected"}), 400
                
            # Save file to a temporary location
            temp_dir = tempfile.gettempdir()
            filepath = os.path.join(temp_dir, uploaded_file.filename)
            uploaded_file.save(filepath)
            is_temp = True
            
        # Parse binary
        parser = BinaryParser(filepath)
        metadata = parser.get_metadata()
        
        with open(filepath, "rb") as f:
            data = f.read()
            
        # 1. Entropy calculation
        entropy_analyzer = EntropyAnalyzer(data)
        entropy_points = entropy_analyzer.get_sliding_entropy()
        
        # 2. Cryptographic constant scanner
        constants_matches = scanner.scan_binary(data)
        
        # 3. Recover function blocks and run classification
        functions = extract_functions(parser, data)
        
        # Collect all active primitives found in the functions
        detected_primitives = list(set([f["predicted_class"] for f in functions if f["predicted_class"] != "Non-Cryptographic"]))
        
        # 4. Protocol reconstruction
        protocols = reconstructor.reconstruct(detected_primitives)
        
        response = {
            "metadata": metadata,
            "entropy": entropy_points,
            "constants": constants_matches,
            "functions": functions,
            "protocols": protocols
        }
        return jsonify(response)
        
    except Exception as e:
        import traceback
        traceback.print_exc()
        return jsonify({"error": str(e)}), 500
        
    finally:
        # Clean up temporary uploaded files
        if is_temp and filepath and os.path.exists(filepath):
            try:
                os.remove(filepath)
            except Exception:
                pass

if __name__ == '__main__':
    # Run server locally on port 5000
    app.run(host='0.0.0.0', port=5000, debug=True)
