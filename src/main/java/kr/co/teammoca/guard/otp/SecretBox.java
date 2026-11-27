package kr.co.teammoca.guard.otp;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

import kr.co.teammoca.guard.config.GuardProperties;

/**
 * OTP 비밀값을 DB 에 평문으로 두지 않는다 — AES-256-GCM 으로 잠근다.
 * 열쇠는 환경변수 GUARD_SECRET_KEY(아무 글자, SHA-256 으로 늘림), 없으면 DB 옆 guard.key 파일을 만들어 쓴다.
 * 운영에서는 환경변수로 두고 guard.key 는 쓰지 않는 것을 권한다(DB 와 열쇠가 한 폴더에 있으면 같이 샌다).
 */
@Component
public class SecretBox {

    private static final Logger logger = LoggerFactory.getLogger(SecretBox.class);
    private static final SecureRandom RND = new SecureRandom();

    private final SecretKeySpec key;

    public SecretBox(GuardProperties props) throws Exception {
        String env = System.getenv("GUARD_SECRET_KEY");
        String material;
        if (env != null && !env.isBlank()) {
            material = env.trim();
        } else {
            File db = new File(props.dbFile());
            Path keyFile = (db.getParentFile() == null ? new File("guard.key") : new File(db.getParentFile(), "guard.key")).toPath();
            if (!Files.exists(keyFile)) {
                byte[] b = new byte[32];
                RND.nextBytes(b);
                Files.writeString(keyFile, Base64.getEncoder().encodeToString(b));
                logger.warn("GUARD_SECRET_KEY 가 없어 열쇠 파일을 새로 만들었습니다: {} — 운영에서는 환경변수로 두세요", keyFile.toAbsolutePath());
            }
            material = Files.readString(keyFile).trim();
        }
        byte[] k = MessageDigest.getInstance("SHA-256").digest(material.getBytes(StandardCharsets.UTF_8));
        this.key = new SecretKeySpec(k, "AES");
    }

    public String seal(String plain) {
        try {
            byte[] iv = new byte[12];
            RND.nextBytes(iv);
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(128, iv));
            byte[] ct = c.doFinal(plain.getBytes(StandardCharsets.UTF_8));
            byte[] out = new byte[iv.length + ct.length];
            System.arraycopy(iv, 0, out, 0, iv.length);
            System.arraycopy(ct, 0, out, iv.length, ct.length);
            return Base64.getEncoder().encodeToString(out);
        } catch (Exception e) {
            throw new IllegalStateException("암호화 실패", e);
        }
    }

    public String open(String sealed) {
        try {
            byte[] in = Base64.getDecoder().decode(sealed);
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(128, in, 0, 12));
            return new String(c.doFinal(in, 12, in.length - 12), StandardCharsets.UTF_8);
        } catch (Exception e) {
            throw new IllegalStateException("복호화 실패 — 열쇠(GUARD_SECRET_KEY)가 바뀌었을 수 있습니다", e);
        }
    }
}
