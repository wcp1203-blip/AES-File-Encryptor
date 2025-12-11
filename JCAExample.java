import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.nio.charset.StandardCharsets;
import java.util.Base64;

public class JCAExample {
    public static void main(String[] args) {
        String originalString = "Hello, JCA!";

        try {
            // 1. 取得 Engine 實例：指定演算法 "SHA-256"
            // JCA 會自動尋找預設 Provider 中是否有此演算法的實作
            MessageDigest digest = MessageDigest.getInstance("SHA-256");

            // 2. 傳入數據
            byte[] encodedhash = digest.digest(
                    originalString.getBytes(StandardCharsets.UTF_8));

            // 3. 轉換為可讀字串 (Base64)
            String hashString = Base64.getEncoder().encodeToString(encodedhash);

            System.out.println("原始字串: " + originalString);
            System.out.println("SHA-256 (Base64): " + hashString);

        } catch (NoSuchAlgorithmException e) {
            System.err.println("找不到指定的演算法！");
        }
    }
}
