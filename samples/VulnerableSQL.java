import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.Statement;

public class VulnerableSQL {
    public void login(String user) throws Exception {
        Connection conn = DriverManager.getConnection("jdbc:mysql://localhost/test");
        Statement stmt = conn.createStatement();
        stmt.execute("SELECT * FROM users WHERE name='" + user + "'");
    }
}
