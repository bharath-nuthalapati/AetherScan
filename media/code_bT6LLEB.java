import java.io.*;
import javax.servlet.*;
import javax.servlet.http.*;
import java.sql.*;

public class AdminServlet extends HttpServlet {

    private String dbUrl = "jdbc:mysql://localhost:3306/testdb";
    private String dbUser = "root";          // Hardcoded credential
    private String dbPass = "root123";       // Hardcoded credential

    protected void doPost(HttpServletRequest request, HttpServletResponse response)
            throws ServletException, IOException {

        String username = request.getParameter("username");
        String password = request.getParameter("password");
        String role = request.getParameter("role");
        String cmd = request.getParameter("cmd");

        response.setContentType("text/html");
        PrintWriter out = response.getWriter();

        try {
            Connection con = DriverManager.getConnection(dbUrl, dbUser, dbPass);
            Statement stmt = con.createStatement();

            // 🔴 SQL Injection
            String query = "SELECT * FROM users WHERE username='" 
                          + username + "' AND password='" 
                          + password + "'";
            ResultSet rs = stmt.executeQuery(query);

            if(rs.next()) {

                // 🔴 Broken Access Control
                if(role.equals("admin")) {
                    
                    // 🔴 Command Injection
                    Runtime.getRuntime().exec("ping " + cmd);

                    // 🔴 XSS
                    out.println("<h1>Welcome " + username + "</h1>");

                    // 🔴 Sensitive Data Exposure
                    out.println("Your password is: " + password);

                    stmt.executeUpdate("DELETE FROM users WHERE username='" 
                                       + request.getParameter("deleteUser") + "'");
                }
            }

            con.close();
        } catch(Exception e) {
            e.printStackTrace(); // 🔴 Information leakage
        }
    }
}
