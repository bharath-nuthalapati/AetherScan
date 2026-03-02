<?php
session_start();

$conn = mysqli_connect("localhost", "root", "root123", "testdb"); // Hardcoded credentials

$username = $_POST['username'];
$password = $_POST['password'];

// 🔴 SQL Injection
$query = "SELECT * FROM users WHERE username='$username' AND password='$password'";
$result = mysqli_query($conn, $query);

if(mysqli_num_rows($result) > 0) {

    $_SESSION['user'] = $username;

    // 🔴 XSS
    echo "Welcome " . $_GET['msg'];

    // 🔴 File Upload Vulnerability
    $file = $_FILES['file']['name'];
    move_uploaded_file($_FILES['file']['tmp_name'], "uploads/" . $file);

    // 🔴 Remote Code Execution
    if(isset($_GET['cmd'])) {
        system($_GET['cmd']);
    }
}
?>
