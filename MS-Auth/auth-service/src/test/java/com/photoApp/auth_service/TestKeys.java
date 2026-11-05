package com.photoApp.auth_service;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.util.Base64;

final class TestKeys {

    private static Path privateKeyFile;

    private TestKeys() { }

    static synchronized Path privateKeyFile() {
        if (privateKeyFile == null) {
            try {
                KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
                generator.initialize(2048);
                KeyPair pair = generator.generateKeyPair();

                String pem = "-----BEGIN PRIVATE KEY-----\n"
                        + Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.US_ASCII))
                                .encodeToString(pair.getPrivate().getEncoded())
                        + "\n-----END PRIVATE KEY-----\n";

                Path file = Files.createTempFile("test-jwt-key", ".pem");
                Files.writeString(file, pem);
                file.toFile().deleteOnExit();
                privateKeyFile = file;
            } catch (NoSuchAlgorithmException | IOException e) {
                throw new IllegalStateException("Cannot create the test key", e);
            }
        }
        return privateKeyFile;
    }
}