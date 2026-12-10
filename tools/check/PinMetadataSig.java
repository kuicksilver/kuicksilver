// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
// The signature check of tools/check/pin-metadata.py, run as a single-file program on BouncyCastle (the jars of the Gradle
// distribution): java -cp <bcprov:bcpg:bcutil> tools/check/PinMetadataSig.java <keyring.keys>. GnuPG is no option, it
// refuses the keys of the keyring that carry no user ID. Reads "<file>\t<signature file>" lines and prints for each
// "<file>\t<status>\t<signers>": status BAD when any signature of the .asc made by a key of the keyring does not verify
// (Gradle fails on that too, even beside a good one), else OK when at least one verifies (signers lists each such key as
// <primary fingerprint>/<signing key fingerprint>;), else NOSIG (no signature packet), NOKEY (no key of the keyring made
// it) or ERR <exception>. Revocation, expiry and subkey binding signatures are not checked: gradle/verification-keyring.keys
// is curated (each key reviewed when it is added, CONTRIBUTING.md "Dependency verification"), and Gradle's own check of
// every pinned file still runs on each resolution.
import java.io.BufferedReader;
import java.io.ByteArrayInputStream;
import java.io.FileInputStream;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.bouncycastle.bcpg.ArmoredInputStream;
import org.bouncycastle.openpgp.PGPObjectFactory;
import org.bouncycastle.openpgp.PGPPublicKey;
import org.bouncycastle.openpgp.PGPPublicKeyRing;
import org.bouncycastle.openpgp.PGPPublicKeyRingCollection;
import org.bouncycastle.openpgp.PGPSignature;
import org.bouncycastle.openpgp.PGPSignatureList;
import org.bouncycastle.openpgp.PGPUtil;
import org.bouncycastle.openpgp.operator.bc.BcKeyFingerprintCalculator;
import org.bouncycastle.openpgp.operator.bc.BcPGPContentVerifierBuilderProvider;
import org.bouncycastle.util.encoders.Hex;

public class PinMetadataSig {
    private static final String BEGIN = "-----BEGIN PGP PUBLIC KEY BLOCK-----";
    private static final String END = "-----END PGP PUBLIC KEY BLOCK-----";

    public static void main(String[] args) throws Exception {
        Map<Long, List<PGPPublicKey>> byId = new HashMap<>();
        Map<PGPPublicKey, String> primary = new HashMap<>();
        String text = Files.readString(Path.of(args[0]), StandardCharsets.ISO_8859_1);
        for (int at = text.indexOf(BEGIN); at >= 0; at = text.indexOf(BEGIN, at)) {
            int end = text.indexOf(END, at) + END.length();
            InputStream block = new ArmoredInputStream(new ByteArrayInputStream(text.substring(at, end).getBytes(StandardCharsets.ISO_8859_1)));
            for (PGPPublicKeyRing ring : new PGPPublicKeyRingCollection(block, new BcKeyFingerprintCalculator())) {
                String fingerprint = Hex.toHexString(ring.getPublicKey().getFingerprint()).toUpperCase();
                for (PGPPublicKey key : ring) {
                    byId.computeIfAbsent(key.getKeyID(), id -> new ArrayList<>()).add(key);
                    primary.put(key, fingerprint);
                }
            }
            at = end;
        }
        BufferedReader in = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8));
        for (String line; (line = in.readLine()) != null; ) {
            String[] pair = line.split("\t");
            StringBuilder signers = new StringBuilder();
            String status = "NOSIG";
            boolean bad = false;
            try (InputStream sig = PGPUtil.getDecoderStream(new FileInputStream(pair[1]))) {
                byte[] data = Files.readAllBytes(Path.of(pair[0]));
                PGPObjectFactory objects = new PGPObjectFactory(sig, new BcKeyFingerprintCalculator());
                for (Object o; (o = objects.nextObject()) != null; ) {
                    if (!(o instanceof PGPSignatureList list)) continue;
                    for (PGPSignature s : list) {
                        if (status.equals("NOSIG")) status = "NOKEY";
                        List<PGPPublicKey> keys = byId.getOrDefault(s.getKeyID(), List.of());
                        boolean verified = false;
                        for (PGPPublicKey key : keys) {
                            s.init(new BcPGPContentVerifierBuilderProvider(), key);
                            s.update(data);
                            if (s.verify()) {
                                verified = true;
                                signers.append(primary.get(key)).append('/').append(Hex.toHexString(key.getFingerprint()).toUpperCase()).append(';');
                                break;
                            }
                        }
                        if (!keys.isEmpty() && !verified) bad = true;
                    }
                }
                if (bad) status = "BAD";
                else if (signers.length() > 0) status = "OK";
            } catch (Exception e) {
                status = "ERR " + e.toString().replace('\t', ' ').replace('\n', ' ');
            }
            System.out.println(pair[0] + "\t" + status + "\t" + signers);
        }
    }
}
