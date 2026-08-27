# AI/ML-Based Identification of Cryptographic Primitives and Protocols in Multi-Architecture Firmware Binaries

This repository implements a static-dynamic security analysis tool designed to identify cryptographic primitives (such as **AES**, **ChaCha20**, **RSA**, **SHA-256**, and **MD5**) and reconstruct high-level cryptographic protocols (such as **TLS**, **SSH**, **WireGuard VPN**, and **WPA2/WPA3 Wi-Fi Auth**) directly from stripped, multi-architecture firmware binaries (supporting **ARM**, **MIPS**, and **x86/x64**).

The tool integrates structural static heuristics (Shannon entropy profiling, Boyes-Moore constant scanner), multi-architecture disassembly (via Capstone), and Machine Learning (Random Forest classifier trained on opcode n-gram patterns) to achieve highly accurate and explainable results.

---

## 🚀 Key Features

*   **Multi-Architecture Parsing**: Resolves and maps stripped ELF, PE, and raw binary structures for ARM, MIPS, and x86/x64.
*   **Shannon Entropy Profiling**: Computes sliding-window entropy mappings across the binary to visually locate keys, S-boxes, or encrypted sections.
*   **Cryptographic Constants Detector**: Boyer-Moore scanner that maps initialized constants (e.g., AES S-Boxes, SHA round constants, Blowfish arrays, ChaCha20 matrices).
*   **Code Disassembly & Opcode Classification**: Groups assembly instructions into structural categories (`XOR`, `SHIFT`, `ARITHMETIC`, `LOGIC`, `MEMORY`, `BRANCH`).
*   **Explainable AI (XAI)**: Visualizes feature contributions (XOR ratio, loops, memory reads, entropy) that guided the machine learning classifier's decisions.
*   **Protocol Flow Reconstruction**: Simulates cross-reference (XREF) linking to map functions to high-level handshake steps (e.g. TLS Handshake, SSH connection).
*   **Interactive ML Sandbox**: A playground to dynamically adjust features (e.g., XOR percentage, loop count) to test prediction outcomes in real-time.

---

## 🛠️ System Architecture

```
rosHAN 666/
│
├── app.py                      # Main Flask server (Dashboard & REST API endpoints)
├── requirements.txt            # Python dependency definitions
├── setup.py                    # Environment initialization and checker script
├── run_tests.py                # Unit test suite verifying core calculations
├── verify_api.py               # REST API integration validation client
│
├── core/                       # Analytical modules
│   ├── parser.py               # ELF/PE parsing and CPU arch mapping
│   ├── entropy.py              # Shannon entropy sliding-window scanner
│   ├── constants.py            # Static cryptographic constant registries
│   ├── disassembler.py         # Capstone wrapper and opcode categorizer
│   ├── classifier.py           # Feature extractor and Random Forest training pipeline
│   └── protocol.py             # Protocol flow templates and matching rules
│
├── data/                       # Dataset & synthetic targets
│   ├── generate_samples.py     # Binary synthesizer producing MIPS, ARM, and x86 test targets
│   └── model.pkl               # Saved trained Random Forest model
│
└── templates/                  # Frontend UI layout
    └── index.html              # Sleek dark-mode dashboard (HTML/CSS/JS)
```

---

## ⚡ Setup & Installation

### 1. Requirements
Ensure Python 3.8+ and Pip are installed.

### 2. Auto Setup
Run the setup script to install requirements (`Flask`, `capstone`, `scikit-learn`, `numpy`, `pyelftools`):
```bash
python setup.py
```

### 3. Generate Sample Binaries & Train Model
Synthesize the test files and fit the classifier:
```bash
# Generate synthetic ARM, MIPS, and x86 ELF files
python data/generate_samples.py

# Train the Random Forest classifier
python -c "from core.classifier import CryptoClassifier; clf = CryptoClassifier(); clf.train_model()"
```

---

## 💻 Usage

### Launch Web Server
Run the Flask server:
```bash
python app.py
```
Open **[http://127.0.0.1:5000](http://127.0.0.1:5000)** in your browser to access the GUI Dashboard.

---

## 🧪 Verification & Testing

### Unit Tests
Verify structural calculations and disassemblers:
```bash
python run_tests.py
```

### API Endpoint Tests
Validate endpoint contracts and ML classification precision:
```bash
python verify_api.py
```
