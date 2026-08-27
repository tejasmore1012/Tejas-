import os
import sys
import subprocess

def install_dependencies():
    print("Installing python dependencies...")
    try:
        subprocess.check_call([sys.executable, "-m", "pip", "install", "-r", "requirements.txt"])
        print("Dependencies installed successfully.")
    except Exception as e:
        print(f"Error installing dependencies: {e}")
        print("Please run: pip install -r requirements.txt manually.")

def create_directories():
    directories = ["core", "templates", "data"]
    for dir in directories:
        if not os.path.exists(dir):
            os.makedirs(dir)
            print(f"Created directory: {dir}")
    
    # Create empty __init__.py in core
    init_path = os.path.join("core", "__init__.py")
    if not os.path.exists(init_path):
        with open(init_path, "w") as f:
            pass
        print(f"Created file: {init_path}")

def main():
    create_directories()
    install_dependencies()
    print("Setup completed. You can now write the core files and run the training pipeline.")

if __name__ == "__main__":
    main()
