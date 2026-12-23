/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

// Host benchmark for Phase 6 pure-Kotlin work. Numbers are for the build
// host, NOT the phone. Run after a debug build:
//   javac -cp app/build/tmp/kotlin-classes/debug:<kotlin-stdlib.jar> \
//       -d /tmp/bench benchmarks/Phase6Bench.java
//   java -cp /tmp/bench:app/build/tmp/kotlin-classes/debug:<kotlin-stdlib.jar> Phase6Bench
import com.darkibrahim.safephone.*;
import java.io.*;
import java.security.MessageDigest;
import java.util.*;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;

public class Phase6Bench {
    public static void main(String[] args) throws Exception {
        String[] perms = {"android.permission.READ_SMS","android.permission.CAMERA",
            "android.permission.RECORD_AUDIO","android.permission.ACCESS_FINE_LOCATION",
            "android.permission.READ_CONTACTS"};
        List<AppRiskInput> inputs = new ArrayList<>();
        for (int i = 0; i < 5000; i++) {
            inputs.add(new AppRiskInput("App Number " + i, "com.example.app" + i,
                new HashSet<>(Arrays.asList(perms[0], perms[i % 5], perms[(i + 1) % 5])),
                Set.of(), "com.android.vending", false, false, 34,
                new SigningInfo(), "1.0", 0, 0));
        }
        long sink = 0;
        for (int w = 0; w < 3; w++)
            for (AppRiskInput in : inputs) sink += RiskEngine.INSTANCE.analyzeApp(in).getScore();
        int reps = 20;
        List<AppRisk> risks = new ArrayList<>();
        long t0 = System.nanoTime();
        for (int r = 0; r < reps; r++) {
            risks.clear();
            for (AppRiskInput in : inputs) {
                AppRisk x = RiskEngine.INSTANCE.analyzeApp(in);
                risks.add(x); sink += x.getScore();
            }
        }
        double ms = (System.nanoTime() - t0) / 1e6;
        System.out.printf("kotlin analyzeApp 5000 apps x%d: %.1f ms, %.2f us/app (sink %d)%n",
            reps, ms, ms * 1000 / (5000.0 * reps), sink);

        reps = 200; long n = 0;
        t0 = System.nanoTime();
        for (int r = 0; r < reps; r++) {
            n += RiskEngine.INSTANCE.filterApps(risks, "app number 49", null,
                false, false, true).size();
        }
        ms = (System.nanoTime() - t0) / 1e6;
        System.out.printf("filterApps search+name-sort 5000 apps x%d: %.1f ms, %.3f ms/op (n %d)%n",
            reps, ms, ms / reps, n);

        byte[] data = new byte[64 * 1024 * 1024];
        new Random(42).nextBytes(data);
        for (int chunk : new int[]{64 * 1024, 256 * 1024}) {
            long best = Long.MAX_VALUE;
            for (int r = 0; r < 5; r++) {
                MessageDigest d = MessageDigest.getInstance("SHA-256");
                ByteArrayInputStream in = new ByteArrayInputStream(data);
                byte[] buf = new byte[chunk]; int read;
                long s = System.nanoTime();
                while ((read = in.read(buf)) > 0) d.update(buf, 0, read);
                d.digest();
                best = Math.min(best, System.nanoTime() - s);
            }
            System.out.printf("kotlin SHA-256 64MiB chunk %dKiB: %.1f ms best-of-5, %.0f MiB/s%n",
                chunk / 1024, best / 1e6, 64.0 / (best / 1e9));
        }

        Set<String> threat = new LinkedHashSet<>();
        for (int i = 0; i < 50000; i++) threat.add("evil" + i + ".example.com");
        DomainLists lists = new DomainLists(Set.of(), Set.of(), threat);
        ListJoinCache.INSTANCE.joined(lists); // warm cache + JIT
        reps = 100; long len = 0;
        t0 = System.nanoTime();
        for (int r = 0; r < reps; r++) len += ListJoinCache.INSTANCE.joined(lists).getThird().length();
        ms = (System.nanoTime() - t0) / 1e6;
        System.out.printf("cached join 50k domains x%d: %.2f ms, %.4f ms/op (len %d)%n",
            reps, ms, ms / reps, len / reps);

        SecretKey key = KeyGenerator.getInstance("AES").generateKey();
        String payload = "1700000000000|82|40|2|1\n".repeat(20);
        reps = 2000; len = 0;
        t0 = System.nanoTime();
        for (int r = 0; r < reps; r++) {
            String enc = AesGcmCodec.INSTANCE.encrypt(key, payload, "entries_enc");
            len += AesGcmCodec.INSTANCE.decrypt(key, enc, "entries_enc").length();
        }
        ms = (System.nanoTime() - t0) / 1e6;
        System.out.printf("AES-GCM encrypt+decrypt history-size payload x%d: %.1f ms, %.1f us/op%n",
            reps, ms, ms * 1000 / reps);
    }
}
