package com.photoApp.auth_service.security;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.interfaces.RSAPrivateCrtKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.RSAPublicKeySpec;
import java.util.Base64;

public final class PemKeys {

    private static final String BEGIN = "-----BEGIN PRIVATE KEY-----";
    private static final String END = "-----END PRIVATE KEY-----";
    private static final int MIN_KEY_BITS = 2048;

    private PemKeys() { }

    public static RSAPrivateCrtKey readPrivateKey(Path file) {
        String pem;
        try {
            pem = Files.readString(file);
        } catch (IOException e) {
            throw new IllegalStateException("Cannot read JWT private key file: " + file, e);
        }
        if (!pem.contains(BEGIN)) {
            throw new IllegalStateException(
                    "JWT private key must be a PKCS#8 PEM starting with '" + BEGIN + "'. Generate it with: "
                            + "openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048");
        }
        try {
            String base64 = pem.replace(BEGIN, "").replace(END, "").replaceAll("\\s", "");
            byte[] der = Base64.getDecoder().decode(base64);
            var key = KeyFactory.getInstance("RSA").generatePrivate(new PKCS8EncodedKeySpec(der));

            if (!(key instanceof RSAPrivateCrtKey crtKey)) {
                throw new IllegalStateException("JWT private key must be a standard RSA key");
            }
            if (crtKey.getModulus().bitLength() < MIN_KEY_BITS) {
                throw new IllegalStateException("JWT private key must be at least " + MIN_KEY_BITS + " bits");
            }
            return crtKey;
        } catch (GeneralSecurityException | IllegalArgumentException e) {
            throw new IllegalStateException("Invalid JWT private key in " + file, e);
        }
    }

    public static RSAPublicKey derivePublicKey(RSAPrivateCrtKey privateKey) {
        try {
            return (RSAPublicKey) KeyFactory.getInstance("RSA").generatePublic(
                    new RSAPublicKeySpec(privateKey.getModulus(), privateKey.getPublicExponent()));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Cannot derive the public key", e);
        }
    }
}