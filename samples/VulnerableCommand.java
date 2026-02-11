import java.io.BufferedReader;
import java.io.InputStreamReader;

public class VulnerableCommand {

    public static void main(String[] args) throws Exception {

        // User-controlled input
        String userInput = args[0];

        // ❌ Vulnerable: command injection
        Process process = Runtime.getRuntime().exec(
            "cmd.exe /c dir " + userInput
        );

        BufferedReader reader = new BufferedReader(
            new InputStreamReader(process.getInputStream())
        );

        String line;
        while ((line = reader.readLine()) != null) {
            System.out.println(line);
        }
    }
}
