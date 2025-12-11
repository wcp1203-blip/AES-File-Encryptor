# Java Secure File Encryptor

A robust, Java Swing-based desktop application for secure file encryption and decryption. This tool uses industry-standard cryptographic primitives to ensure confidentiality and integrity of your data.

## Features

- **Secure Encryption**: Uses AES-256 in GCM mode for authenticated encryption.
- **Data Integrity**: Automatically verifies file integrity upon decryption to detect tampering.
- **User-Friendly GUI**: Simple drag-and-drop interface.
- **Batch Processing**: Supports encrypting/decrypting multiple files and folders at once.
- **Password Strength Meter**: Real-time feedback on password complexity.
- **Integrity Check Mode**: Verify file authenticity without decrypting.

## Security Specifications

The system is designed with high-security standards:

- **Algorithm**: AES/GCM/NoPadding
- **Key Size**: 256-bit
- **Key Derivation Function (KDF)**: PBKDF2WithHmacSHA256
  - **Iterations**: 65,536
  - **Salt Length**: 16 bytes (Random per file)
- **Initialization Vector (IV)**: 12 bytes (Random per file)
- **GCM Tag Length**: 128 bits

## Requirements

- **Java Runtime Environment (JRE)**: Java 8 or higher.
- **Java Development Kit (JDK)**: Required if you intend to compile from source.

## Installation & Usage

### Running from Source

1.  **Compile the Code**:
    ```bash
    javac FileEncryptor.java
    ```

2.  **Run the Application**:
    ```bash
    java FileEncryptor
    ```

### How to Use

1.  **Select Files**: Click "Browse..." or drag and drop files/folders into the window.
2.  **Enter Password**: Choose a strong password. The strength meter will guide you.
3.  **Encrypt/Decrypt**:
    - Click **Encrypt All** to secure your files (outputs `.enc` files).
    - Click **Decrypt All** to restore original files.
4.  **Save Output**: Click **Download Output** to save processed files to your desired location.

## File Structure

- `FileEncryptor.java`: Main application source code.
- `JCAExample.java`: A simple example demonstrating Java Cryptography Architecture (SHA-256).

## Disclaimer

This software is provided "as is", without warranty of any kind. While it uses standard security practices, please ensure you remember your password. **There is no backdoors or recovery mechanism for lost passwords.**
