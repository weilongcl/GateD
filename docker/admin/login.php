<?php
require __DIR__ . '/lib.php';

// Logout
if (isset($_GET['logout'])) {
    session_destroy();
    header('Location: login.php');
    exit;
}

$setup = !admin_exists();
$err = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    csrf_check();
    sleep(1); // blunt online brute force; the admin is LAN-only regardless
    $user = trim($_POST['user'] ?? '');
    $pass = $_POST['pass'] ?? '';

    if ($setup) {
        $pass2 = $_POST['pass2'] ?? '';
        if (!preg_match('/^[a-zA-Z0-9._@+-]{1,64}$/', $user)) {
            $err = 'Username may contain letters, digits, dot, dash, underscore, @, + — email addresses work.';
        } elseif (strlen($pass) < 8) {
            $err = 'Password must be at least 8 characters.';
        } elseif ($pass !== $pass2) {
            $err = 'Passwords do not match.';
        } else {
            file_put_contents(ADMIN_AUTH, $user . ':' . password_hash($pass, PASSWORD_BCRYPT) . "\n", LOCK_EX);
            chmod(ADMIN_AUTH, 0640);
            auth_log('admin', $_SERVER['REMOTE_ADDR'] ?? '-', $user, 'setup');
            session_regenerate_id(true);
            $_SESSION['admin'] = $user;
            header('Location: index.php');
            exit;
        }
    } else {
        $line = trim((string)@file_get_contents(ADMIN_AUTH));
        [$u, $hash] = array_pad(explode(':', $line, 2), 2, '');
        if ($user === $u && $hash && password_verify($pass, $hash)) {
            auth_log('admin', $_SERVER['REMOTE_ADDR'] ?? '-', $user, 'ok');
            session_regenerate_id(true);
            $_SESSION['admin'] = $user;
            header('Location: index.php');
            exit;
        }
        auth_log('admin', $_SERVER['REMOTE_ADDR'] ?? '-', $user, 'fail');
        $err = 'Invalid credentials.';
    }
}

page_head($setup ? 'Admin setup' : 'Login');
?>
<div class="card" style="max-width:420px;margin:3rem auto">
<h1><?= $setup ? 'Create the admin account' : 'GateD' ?></h1>
<?php if ($err): ?><div class="flash err"><?= esc($err) ?></div><?php endif; ?>
<?php if ($setup): ?>
<p class="hint">No admin account exists yet. This account controls the whole
gate, so pick a strong password and keep it somewhere safe. Credentials are
stored in <code>/config/auth/admin.passwd</code>.</p>
<?php endif; ?>
<form method="post">
<?= csrf_field() ?>
<label>Username</label>
<input type="text" name="user" required autofocus>
<label>Password</label>
<input type="password" name="pass" required>
<?php if ($setup): ?>
<label>Confirm password</label>
<input type="password" name="pass2" required>
<?php endif; ?>
<div style="margin-top:1rem"><button type="submit"><?= $setup ? 'Create account' : 'Log in' ?></button></div>
</form>
</div>
<?php page_foot(); ?>
