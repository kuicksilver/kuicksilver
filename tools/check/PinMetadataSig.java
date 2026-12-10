// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
// The signature check of tools/check/pin-metadata.py, run as a single-file program on BouncyCastle (the jars of the Gradle
// distribution): java -cp <bcprov:bcpg:bcutil> tools/check/PinMetadataSig.java <keyring.keys>. GnuPG is no option, it
// refuses the keys of the keyring that carry no user ID. Reads "<file>\t<signature file>" lines and prints for each
// "<file>\t<status>\t<signers>": status OK when at least one signature of the .asc verifies with a key of the keyring
// (signers lists each such key as <primary fingerprint>/<signing key fingerprint>;), else NOSIG (no signature packet),
// NOKEY (no key of the keyring made it), BAD (a key of the keyring made it and it does not verify) or ERR <exception>.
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
            try (InputStream sig = PGPUtil.getDecoderStream(new FileInputStream(pair[1]))) {
                byte[] data = Files.readAllBytes(Path.of(pair[0]));
                PGPObjectFactory objects = new PGPObjectFactory(sig, new BcKeyFingerprintCalculator());
                for (Object o; (o = objects.nextObject()) != null; ) {
                    if (!(o instanceof PGPSignatureList list)) continue;
                    for (PGPSignature s : list) {
                        if (status.equals("NOSIG")) status = "NOKEY";
                        for (PGPPublicKey key : byId.getOrDefault(s.getKeyID(), List.of())) {
                            s.init(new BcPGPContentVerifierBuilderProvider(), key);
                            s.update(data);
                            if (s.verify()) {
                                signers.append(primary.get(key)).append('/').append(Hex.toHexString(key.getFingerprint()).toUpperCase()).append(';');
                            } else if (status.equals("NOKEY")) {
                                status = "BAD";
                            }
                        }
                    }
                }
                if (signers.length() > 0) status = "OK";
            } catch (Exception e) {
                status = "ERR " + e.toString().replace('\t', ' ').replace('\n', ' ');
            }
            System.out.println(pair[0] + "\t" + status + "\t" + signers);
        }
    }
}
