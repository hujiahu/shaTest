package com.hujiahu.demo;
import java.security.*;
import java.security.spec.ECGenParameterSpec;

public class PowAndSignDemo {

    // 修改为你的昵称
    private static final String NICKNAME = "TigerHuhuhu";

    public static class PowResult {
        long nonce;
        String hashHex;
        long costMs;
        byte[] rawData;

        public PowResult(long nonce, String hashHex, long costMs, byte[] rawData) {
            this.nonce = nonce;
            this.hashHex = hashHex;
            this.costMs = costMs;
            this.rawData = rawData;
        }
    }

    public static PowResult pow(int difficulty) throws NoSuchAlgorithmException {
        String target = "0".repeat(difficulty);
        MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
        long start = System.currentTimeMillis();
        long nonce = 0;
        while (true) {
            String content = NICKNAME + nonce;
            byte[] digest = sha256.digest(content.getBytes());
            StringBuilder hex = new StringBuilder();
            for (byte b : digest) {
                hex.append(String.format("%02x", b));
            }
            String hashHex = hex.toString();
            if (hashHex.startsWith(target)) {
                long cost = System.currentTimeMillis() - start;
                return new PowResult(nonce, hashHex, cost, content.getBytes());
            }
            nonce++;
        }
    }

    public static void main(String[] args) throws Exception {
        // POW 难度 4
        PowResult pow4 = pow(4);
        System.out.printf("【难度4】nonce=%d, hash=%s, 耗时=%d ms%n",
                pow4.nonce, pow4.hashHex, pow4.costMs);

        // POW 难度 5
        PowResult pow5 = pow(5);
        System.out.printf("【难度5】nonce=%d, hash=%s, 耗时=%d ms%n",
                pow5.nonce, pow5.hashHex, pow5.costMs);

        byte[] data = pow4.rawData;

        // ========== RSA 签名验签 ==========
        KeyPairGenerator rsaGen = KeyPairGenerator.getInstance("RSA");
        rsaGen.initialize(2048);
        KeyPair rsaPair = rsaGen.generateKeyPair();
        PrivateKey rsaPri = rsaPair.getPrivate();
        PublicKey rsaPub = rsaPair.getPublic();

        Signature rsaSig = Signature.getInstance("SHA256withRSA");
        rsaSig.initSign(rsaPri);
        rsaSig.update(data);
        byte[] rsaSign = rsaSig.sign();

        Signature rsaVerify = Signature.getInstance("SHA256withRSA");
        rsaVerify.initVerify(rsaPub);
        rsaVerify.update(data);
        boolean rsaOk = rsaVerify.verify(rsaSign);
        System.out.println("RSA 验签结果：" + (rsaOk ? "✅ 成功" : "❌ 失败"));

        // ========== ECC secp256k1 ECDSA 签名验签 ==========
        KeyPairGenerator ecGen = KeyPairGenerator.getInstance("EC");
        ecGen.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair ecPair = ecGen.generateKeyPair();
        PrivateKey ecPri = ecPair.getPrivate();
        PublicKey ecPub = ecPair.getPublic();

        Signature ecSig = Signature.getInstance("SHA256withECDSA");
        ecSig.initSign(ecPri);
        ecSig.update(data);
        byte[] ecSign = ecSig.sign();

        Signature ecVerify = Signature.getInstance("SHA256withECDSA");
        ecVerify.initVerify(ecPub);
        ecVerify.update(data);
        boolean ecOk = ecVerify.verify(ecSign);
        System.out.println("ECC(secp256r1) 验签结果：" + (ecOk ? "✅ 成功" : "❌ 失败"));
    }
}
