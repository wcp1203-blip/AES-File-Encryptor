import javax.crypto.Cipher;
import javax.crypto.CipherInputStream;
import javax.crypto.CipherOutputStream;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import javax.swing.*;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;
import java.awt.*;
import java.awt.datatransfer.DataFlavor;
import java.awt.dnd.*;
import java.io.*;
import java.nio.file.*;
import java.nio.file.attribute.BasicFileAttributes;
import java.security.SecureRandom;
import java.security.spec.KeySpec;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * Java Swing File Encryption/Decryption Tool
 * 
 * Security Specs:
 * - Algorithm: AES/GCM/NoPadding
 * - Key Size: 256 bits
 * - IV Length: 12 bytes
 * - GCM Tag: 128 bits
 * - KDF: PBKDF2WithHmacSHA256 (65536 iterations, 16 bytes salt)
 */
public class FileEncryptor extends JFrame {

    // --- Cryptographic Constants ---
    private static final String ALGORITHM = "AES/GCM/NoPadding";
    private static final int AES_KEY_SIZE = 256; // bits
    private static final int GCM_IV_LENGTH = 12; // bytes
    private static final int GCM_TAG_LENGTH = 128; // bits
    private static final int SALT_LENGTH = 16; // bytes
    private static final int PBKDF2_ITERATIONS = 65536;
    private static final String KDF_ALGORITHM = "PBKDF2WithHmacSHA256";

    // --- Enums ---
    private enum OperationMode {
        ENCRYPT, DECRYPT, INTEGRITY_CHECK
    }

    // --- GUI Components ---
    private JTextField filePathField;
    private JPasswordField passwordField;
    private JProgressBar strengthBar; // Password Strength Bar
    private JLabel strengthLabel; // Password Strength Text
    private JTextArea statusArea;
    private JButton encryptButton;
    private JButton decryptButton;
    private JButton checkIntegrityButton;
    private JButton browseButton;
    private JButton downloadButton;
    private JProgressBar progressBar;

    // --- State ---
    private List<File> selectedFiles = new ArrayList<>();
    private Path tempOutputDir; // Temporary directory for processed files

    public FileEncryptor() {
        super("Java Secure File Encryptor");
        setupUI();
    }

    private void setupUI() {
        setDefaultCloseOperation(JFrame.EXIT_ON_CLOSE);
        setSize(650, 600); // Increased height for strength meter
        setLocationRelativeTo(null);
        setLayout(new BorderLayout(10, 10));

        // Enable Drag & Drop
        enableDragAndDrop();

        // Top Control Panel
        JPanel controlPanel = new JPanel(new GridBagLayout());
        controlPanel.setBorder(BorderFactory.createEmptyBorder(10, 10, 10, 10));
        GridBagConstraints gbc = new GridBagConstraints();
        gbc.fill = GridBagConstraints.HORIZONTAL;
        gbc.insets = new Insets(5, 5, 5, 5);

        // File Selection
        gbc.gridx = 0;
        gbc.gridy = 0;
        controlPanel.add(new JLabel("Files:"), gbc);

        filePathField = new JTextField();
        filePathField.setEditable(false);
        filePathField.setText("No files selected");
        gbc.gridx = 1;
        gbc.gridy = 0;
        gbc.weightx = 1.0;
        controlPanel.add(filePathField, gbc);

        browseButton = new JButton("Browse...");
        browseButton.addActionListener(e -> chooseFile());
        gbc.gridx = 2;
        gbc.gridy = 0;
        gbc.weightx = 0;
        controlPanel.add(browseButton, gbc);

        // Password Input
        gbc.gridx = 0;
        gbc.gridy = 1;
        gbc.weightx = 0;
        controlPanel.add(new JLabel("Password:"), gbc);

        passwordField = new JPasswordField();
        gbc.gridx = 1;
        gbc.gridy = 1;
        gbc.weightx = 1.0;
        gbc.gridwidth = 2;
        controlPanel.add(passwordField, gbc);

        // Password Strength Meter
        gbc.gridx = 1;
        gbc.gridy = 2;
        gbc.gridwidth = 1;
        gbc.weightx = 0.8;
        strengthBar = new JProgressBar(0, 100);
        strengthBar.setStringPainted(false);
        strengthBar.setPreferredSize(new Dimension(100, 5));
        controlPanel.add(strengthBar, gbc);

        gbc.gridx = 2;
        gbc.gridy = 2;
        gbc.gridwidth = 1;
        gbc.weightx = 0.2;
        strengthLabel = new JLabel("Enter Password");
        strengthLabel.setFont(new Font("SansSerif", Font.PLAIN, 10));
        controlPanel.add(strengthLabel, gbc);

        // Add Listener for Password Strength
        passwordField.getDocument().addDocumentListener(new DocumentListener() {
            public void insertUpdate(DocumentEvent e) {
                updateStrength();
            }

            public void removeUpdate(DocumentEvent e) {
                updateStrength();
            }

            public void changedUpdate(DocumentEvent e) {
                updateStrength();
            }
        });

        // Action Buttons
        JPanel buttonPanel = new JPanel(new FlowLayout(FlowLayout.CENTER, 10, 0));
        encryptButton = new JButton("Encrypt All");
        decryptButton = new JButton("Decrypt All");
        checkIntegrityButton = new JButton("Check Integrity");
        downloadButton = new JButton("Download Output");
        downloadButton.setEnabled(false);

        encryptButton.addActionListener(e -> processFiles(OperationMode.ENCRYPT));
        decryptButton.addActionListener(e -> processFiles(OperationMode.DECRYPT));
        checkIntegrityButton.addActionListener(e -> processFiles(OperationMode.INTEGRITY_CHECK));
        downloadButton.addActionListener(e -> saveOutput());

        buttonPanel.add(encryptButton);
        buttonPanel.add(decryptButton);
        buttonPanel.add(checkIntegrityButton);
        buttonPanel.add(downloadButton);

        gbc.gridx = 0;
        gbc.gridy = 3;
        gbc.gridwidth = 3;
        gbc.weightx = 0;
        controlPanel.add(buttonPanel, gbc);

        // Progress Bar
        progressBar = new JProgressBar(0, 100);
        progressBar.setStringPainted(true);
        gbc.gridx = 0;
        gbc.gridy = 4;
        gbc.gridwidth = 3;
        gbc.fill = GridBagConstraints.HORIZONTAL;
        controlPanel.add(progressBar, gbc);

        add(controlPanel, BorderLayout.NORTH);

        // Status Area
        statusArea = new JTextArea();
        statusArea.setEditable(false);
        statusArea.setFont(new Font("Monospaced", Font.PLAIN, 12));
        JScrollPane scrollPane = new JScrollPane(statusArea);
        scrollPane.setBorder(BorderFactory.createTitledBorder("Status Log"));
        add(scrollPane, BorderLayout.CENTER);
    }

    private void updateStrength() {
        char[] passChars = passwordField.getPassword();
        String password = new String(passChars);

        if (password.isEmpty()) {
            strengthBar.setValue(0);
            strengthLabel.setText("");
            return;
        }

        int score = 0;
        String feedback = "";

        // Criteria
        boolean hasLength = password.length() >= 8;
        boolean hasDigit = password.matches(".*\\d.*");
        boolean hasUpper = password.matches(".*[A-Z].*");
        boolean hasLower = password.matches(".*[a-z].*");
        boolean hasSpecial = password.matches(".*[!@#$%^&*()_+\\-=\\[\\]{};':\"\\\\|,.<>/?].*");

        if (hasLength)
            score += 20;
        if (hasDigit)
            score += 20;
        if (hasUpper)
            score += 20;
        if (hasLower)
            score += 20;
        if (hasSpecial)
            score += 20;

        strengthBar.setValue(score);

        if (score < 40) {
            strengthBar.setForeground(Color.RED);
            strengthLabel.setText("Weak");
            strengthLabel.setForeground(Color.RED);
        } else if (score < 80) {
            strengthBar.setForeground(Color.ORANGE);
            strengthLabel.setText("Medium");
            strengthLabel.setForeground(Color.ORANGE);
        } else {
            strengthBar.setForeground(new Color(0, 128, 0)); // Dark Green
            strengthLabel.setText("Strong");
            strengthLabel.setForeground(new Color(0, 128, 0));
        }

        // Clear array for security
        Arrays.fill(passChars, '0');
    }

    private void enableDragAndDrop() {
        new DropTarget(this, new DropTargetAdapter() {
            @Override
            public void drop(DropTargetDropEvent dtde) {
                try {
                    dtde.acceptDrop(DnDConstants.ACTION_COPY);
                    @SuppressWarnings("unchecked")
                    List<File> droppedFiles = (List<File>) dtde.getTransferable()
                            .getTransferData(DataFlavor.javaFileListFlavor);
                    if (droppedFiles != null && !droppedFiles.isEmpty()) {
                        updateSelectedFiles(droppedFiles);
                    }
                } catch (Exception ex) {
                    ex.printStackTrace();
                }
            }
        });
    }

    private void chooseFile() {
        JFileChooser fileChooser = new JFileChooser();
        fileChooser.setMultiSelectionEnabled(true);
        fileChooser.setFileSelectionMode(JFileChooser.FILES_AND_DIRECTORIES);

        int result = fileChooser.showOpenDialog(this);
        if (result == JFileChooser.APPROVE_OPTION) {
            File[] files = fileChooser.getSelectedFiles();
            updateSelectedFiles(Arrays.asList(files));
        }
    }

    private void updateSelectedFiles(List<File> files) {
        this.selectedFiles = files;
        if (files.isEmpty()) {
            filePathField.setText("No files selected");
        } else if (files.size() == 1) {
            filePathField.setText(files.get(0).getAbsolutePath());
        } else {
            filePathField.setText(files.size() + " files/folders selected");
        }
        downloadButton.setEnabled(false);
        log("Selected " + files.size() + " items.");
    }

    private void log(String message) {
        SwingUtilities.invokeLater(() -> statusArea.append(message + "\n"));
    }

    /**
     * Main processing logic
     */
    private void processFiles(OperationMode mode) {
        char[] password = passwordField.getPassword();

        if (selectedFiles == null || selectedFiles.isEmpty()) {
            JOptionPane.showMessageDialog(this, "Please select files first!", "Error", JOptionPane.ERROR_MESSAGE);
            return;
        }
        if (password.length == 0) {
            JOptionPane.showMessageDialog(this, "Please enter a password!", "Error", JOptionPane.ERROR_MESSAGE);
            return;
        }

        // Disable UI
        encryptButton.setEnabled(false);
        decryptButton.setEnabled(false);
        checkIntegrityButton.setEnabled(false);
        browseButton.setEnabled(false);
        downloadButton.setEnabled(false);
        statusArea.setText("");
        progressBar.setValue(0);

        new Thread(() -> {
            try {
                // Create Temp Directory (Only needed for Encrypt/Decrypt)
                if (mode != OperationMode.INTEGRITY_CHECK) {
                    tempOutputDir = Files.createTempDirectory("FileEncryptor_");
                    log("Created temporary output directory.");
                }

                // Collect all files
                List<File> allFilesToProcess = new ArrayList<>();
                for (File file : selectedFiles) {
                    collectFiles(file, allFilesToProcess);
                }

                log("Total files to process: " + allFilesToProcess.size());

                int totalFiles = allFilesToProcess.size();
                int processedCount = 0;

                for (File file : allFilesToProcess) {
                    processedCount++;
                    final int currentFileIndex = processedCount;
                    SwingUtilities.invokeLater(() -> {
                        statusArea.append(String.format("[%d/%d] Processing: %s\n", currentFileIndex, totalFiles,
                                file.getName()));
                    });

                    try {
                        if (mode == OperationMode.INTEGRITY_CHECK) {
                            if (!file.getName().endsWith(".enc")) {
                                log("Skipping non-.enc file: " + file.getName());
                            } else {
                                performIntegrityCheck(file, password);
                            }
                        } else {
                            // Encrypt/Decrypt Logic
                            Path relativePath = getRelativePath(file);
                            Path outputPath = tempOutputDir.resolve(relativePath);
                            Files.createDirectories(outputPath.getParent());

                            if (mode == OperationMode.ENCRYPT) {
                                if (file.getName().endsWith(".enc"))
                                    continue;
                                performEncryption(file, outputPath.toFile(), password);
                            } else {
                                if (!file.getName().endsWith(".enc"))
                                    continue;
                                performDecryption(file, outputPath.toFile(), password);
                            }
                        }
                    } catch (Exception e) {
                        log("Error processing " + file.getName() + ": " + e.getMessage());
                    }

                    int progress = (int) ((processedCount * 100) / totalFiles);
                    SwingUtilities.invokeLater(() -> progressBar.setValue(progress));
                }

                log("Operation completed!");

                if (mode != OperationMode.INTEGRITY_CHECK) {
                    log("Click 'Download Output' to save files.");
                    SwingUtilities.invokeLater(() -> downloadButton.setEnabled(true));
                } else {
                    JOptionPane.showMessageDialog(this, "Integrity Check Completed.\nCheck log for details.", "Done",
                            JOptionPane.INFORMATION_MESSAGE);
                }

            } catch (Exception e) {
                e.printStackTrace();
                log("Critical Error: " + e.getMessage());
                JOptionPane.showMessageDialog(this, "Critical error: " + e.getMessage(), "Error",
                        JOptionPane.ERROR_MESSAGE);
            } finally {
                Arrays.fill(password, '0');
                SwingUtilities.invokeLater(() -> {
                    encryptButton.setEnabled(true);
                    decryptButton.setEnabled(true);
                    checkIntegrityButton.setEnabled(true);
                    browseButton.setEnabled(true);
                });
            }
        }).start();
    }

    private Path getRelativePath(File file) {
        for (File root : selectedFiles) {
            if (root.isDirectory()) {
                try {
                    Path rootPath = root.toPath();
                    Path filePath = file.toPath();
                    if (filePath.startsWith(rootPath)) {
                        return rootPath.getParent().relativize(filePath);
                    }
                } catch (Exception ignored) {
                }
            }
        }
        return Paths.get(file.getName());
    }

    private void saveOutput() {
        if (tempOutputDir == null || !Files.exists(tempOutputDir)) {
            JOptionPane.showMessageDialog(this, "No output to save!", "Error", JOptionPane.ERROR_MESSAGE);
            return;
        }

        try {
            List<Path> rootItems = Files.list(tempOutputDir).toList();

            if (rootItems.isEmpty()) {
                JOptionPane.showMessageDialog(this, "Output directory is empty.", "Info",
                        JOptionPane.INFORMATION_MESSAGE);
                return;
            }

            JFileChooser fileChooser = new JFileChooser();

            if (rootItems.size() == 1 && Files.isRegularFile(rootItems.get(0))) {
                Path singleFile = rootItems.get(0);
                fileChooser.setSelectedFile(singleFile.toFile());
                if (fileChooser.showSaveDialog(this) == JFileChooser.APPROVE_OPTION) {
                    File dest = fileChooser.getSelectedFile();
                    Files.copy(singleFile, dest.toPath(), StandardCopyOption.REPLACE_EXISTING);
                    JOptionPane.showMessageDialog(this, "File saved successfully!", "Success",
                            JOptionPane.INFORMATION_MESSAGE);
                }
            } else {
                fileChooser.setFileSelectionMode(JFileChooser.DIRECTORIES_ONLY);
                fileChooser.setDialogTitle("Select Directory to Save Output");
                if (fileChooser.showSaveDialog(this) == JFileChooser.APPROVE_OPTION) {
                    File destDir = fileChooser.getSelectedFile();
                    for (Path path : rootItems) {
                        copyRecursively(path, destDir.toPath().resolve(path.getFileName()));
                    }
                    JOptionPane.showMessageDialog(this, "Files saved successfully to: " + destDir.getName(), "Success",
                            JOptionPane.INFORMATION_MESSAGE);
                }
            }

        } catch (Exception e) {
            e.printStackTrace();
            JOptionPane.showMessageDialog(this, "Error saving files: " + e.getMessage(), "Error",
                    JOptionPane.ERROR_MESSAGE);
        }
    }

    private void copyRecursively(Path source, Path dest) throws IOException {
        Files.walkFileTree(source, new SimpleFileVisitor<Path>() {
            @Override
            public FileVisitResult preVisitDirectory(Path dir, BasicFileAttributes attrs) throws IOException {
                Path targetDir = dest.resolve(source.relativize(dir));
                if (!Files.exists(targetDir)) {
                    Files.createDirectories(targetDir);
                }
                return FileVisitResult.CONTINUE;
            }

            @Override
            public FileVisitResult visitFile(Path file, BasicFileAttributes attrs) throws IOException {
                Files.copy(file, dest.resolve(source.relativize(file)), StandardCopyOption.REPLACE_EXISTING);
                return FileVisitResult.CONTINUE;
            }
        });
    }

    private void collectFiles(File root, List<File> list) {
        if (root.isFile()) {
            list.add(root);
        } else if (root.isDirectory()) {
            File[] children = root.listFiles();
            if (children != null) {
                for (File child : children) {
                    collectFiles(child, list);
                }
            }
        }
    }

    private void performEncryption(File inputFile, File outputFile, char[] password) throws Exception {
        if (!outputFile.getName().endsWith(".enc")) {
            outputFile = new File(outputFile.getAbsolutePath() + ".enc");
        }

        byte[] salt = new byte[SALT_LENGTH];
        SecureRandom random = new SecureRandom();
        random.nextBytes(salt);

        byte[] iv = new byte[GCM_IV_LENGTH];
        random.nextBytes(iv);

        SecretKey secretKey = deriveKey(password, salt);

        Cipher cipher = Cipher.getInstance(ALGORITHM);
        GCMParameterSpec gcmSpec = new GCMParameterSpec(GCM_TAG_LENGTH, iv);
        cipher.init(Cipher.ENCRYPT_MODE, secretKey, gcmSpec);

        try (FileInputStream fis = new FileInputStream(inputFile);
                FileOutputStream fos = new FileOutputStream(outputFile)) {
            fos.write(salt);
            fos.write(iv);
            try (CipherOutputStream cos = new CipherOutputStream(fos, cipher)) {
                byte[] buffer = new byte[8192];
                int bytesRead;
                while ((bytesRead = fis.read(buffer)) != -1) {
                    cos.write(buffer, 0, bytesRead);
                }
            }
        }
    }

    private void performDecryption(File inputFile, File outputFile, char[] password) throws Exception {
        String name = outputFile.getName();
        if (name.endsWith(".enc")) {
            name = name.substring(0, name.length() - 4);
        } else {
            name = name + "_decrypted";
        }
        outputFile = new File(outputFile.getParent(), name);

        try (FileInputStream fis = new FileInputStream(inputFile)) {
            byte[] salt = new byte[SALT_LENGTH];
            if (fis.read(salt) != SALT_LENGTH)
                throw new IOException("Invalid Salt");

            byte[] iv = new byte[GCM_IV_LENGTH];
            if (fis.read(iv) != GCM_IV_LENGTH)
                throw new IOException("Invalid IV");

            SecretKey secretKey = deriveKey(password, salt);

            Cipher cipher = Cipher.getInstance(ALGORITHM);
            GCMParameterSpec gcmSpec = new GCMParameterSpec(GCM_TAG_LENGTH, iv);
            cipher.init(Cipher.DECRYPT_MODE, secretKey, gcmSpec);

            try (CipherInputStream cis = new CipherInputStream(fis, cipher);
                    FileOutputStream fos = new FileOutputStream(outputFile)) {
                byte[] buffer = new byte[8192];
                int bytesRead;
                while ((bytesRead = cis.read(buffer)) != -1) {
                    fos.write(buffer, 0, bytesRead);
                }
            }
        } catch (IOException e) {
            if (e.getCause() instanceof javax.crypto.AEADBadTagException) {
                throw new Exception("Incorrect password or file corrupted");
            } else {
                throw e;
            }
        }
    }

    private void performIntegrityCheck(File inputFile, char[] password) throws Exception {
        try (FileInputStream fis = new FileInputStream(inputFile)) {
            byte[] salt = new byte[SALT_LENGTH];
            if (fis.read(salt) != SALT_LENGTH)
                throw new IOException("Invalid Salt");

            byte[] iv = new byte[GCM_IV_LENGTH];
            if (fis.read(iv) != GCM_IV_LENGTH)
                throw new IOException("Invalid IV");

            SecretKey secretKey = deriveKey(password, salt);

            Cipher cipher = Cipher.getInstance(ALGORITHM);
            GCMParameterSpec gcmSpec = new GCMParameterSpec(GCM_TAG_LENGTH, iv);
            cipher.init(Cipher.DECRYPT_MODE, secretKey, gcmSpec);

            try (CipherInputStream cis = new CipherInputStream(fis, cipher)) {
                byte[] buffer = new byte[8192];
                while (cis.read(buffer) != -1) {
                    // Do nothing
                }
            }
            log("Integrity Check PASSED: " + inputFile.getName());
        } catch (IOException e) {
            if (e.getCause() instanceof javax.crypto.AEADBadTagException) {
                log("Integrity Check FAILED: " + inputFile.getName() + " (Tag Mismatch)");
                throw new Exception("Integrity Check Failed: Tag Mismatch");
            } else {
                throw e;
            }
        }
    }

    private SecretKey deriveKey(char[] password, byte[] salt) throws Exception {
        SecretKeyFactory factory = SecretKeyFactory.getInstance(KDF_ALGORITHM);
        KeySpec spec = new PBEKeySpec(password, salt, PBKDF2_ITERATIONS, AES_KEY_SIZE);
        SecretKey tmp = factory.generateSecret(spec);
        return new SecretKeySpec(tmp.getEncoded(), "AES");
    }

    public static void main(String[] args) {
        try {
            UIManager.setLookAndFeel(UIManager.getSystemLookAndFeelClassName());
        } catch (Exception ignored) {
        }

        SwingUtilities.invokeLater(() -> {
            new FileEncryptor().setVisible(true);
        });
    }
}
