//! The files of the made-up portal in the fake shell: the site under `/var/www/portal`, and the
//! configuration of the nginx, PHP, MySQL and Redis that serve it ([`crate::decoy`]). The site's
//! `.env` and `.git` carry canaries, so they are planted for each reader instead
//! ([`crate::canary::Canaries::shell_files`]).
//!
//! The code is written for this decoy. The configuration files hold the settings that matter, not
//! the packages' full text.

use crate::etc::{ADM_GID, DEPLOY, MYSQL, REDIS, WWW_DATA};

/// `(path, content, permissions, (uid, gid))`; a path ending in `/` is a directory.
pub(crate) type Entry = (&'static str, &'static str, u32, (u32, u32));

const ROOT: (u32, u32) = (0, 0);
/// The checkout is `deploy`'s and the web server's group reads it.
const SITE: (u32, u32) = (DEPLOY.0, WWW_DATA.1);

pub(crate) const FILES: &[Entry] = &[
    ("/home/deploy/", "", 0o750, DEPLOY),
    ("/home/ubuntu/", "", 0o750, (1000, 1000)),
    ("/var/www/portal/", "", 0o755, SITE),
    ("/var/www/portal/index.php", INDEX, 0o644, SITE),
    ("/var/www/portal/app/", "", 0o755, SITE),
    ("/var/www/portal/app/config.php", CONFIG, 0o644, SITE),
    ("/var/www/portal/app/db.php", DB, 0o644, SITE),
    ("/var/www/portal/app/pages.php", PAGES, 0o644, SITE),
    (
        "/var/www/portal/robots.txt",
        "User-agent: *\nDisallow: /\n",
        0o644,
        SITE,
    ),
    ("/var/www/portal/uploads/", "", 0o775, WWW_DATA),
    ("/etc/nginx/nginx.conf", NGINX, 0o644, ROOT),
    ("/etc/nginx/conf.d/", "", 0o755, ROOT),
    ("/etc/nginx/mime.types", MIME, 0o644, ROOT),
    ("/etc/nginx/modules-enabled/", "", 0o755, ROOT),
    ("/etc/nginx/snippets/fastcgi-php.conf", FASTCGI, 0o644, ROOT),
    ("/etc/nginx/sites-available/portal", NGINX_SITE, 0o644, ROOT),
    ("/etc/php/8.1/fpm/php-fpm.conf", FPM, 0o644, ROOT),
    ("/etc/php/8.1/fpm/pool.d/www.conf", FPM_POOL, 0o644, ROOT),
    ("/etc/mysql/my.cnf", MY_CNF, 0o644, ROOT),
    ("/etc/mysql/conf.d/mysql.cnf", "[mysql]\n", 0o644, ROOT),
    (
        "/etc/mysql/mysql.conf.d/mysqld.cnf",
        MYSQLD_CNF,
        0o644,
        ROOT,
    ),
    ("/etc/redis/", "", 0o750, (REDIS.0, REDIS.1)),
    ("/etc/redis/redis.conf", REDIS_CONF, 0o640, REDIS),
    ("/var/lib/mysql/", "", 0o750, MYSQL),
    ("/var/lib/mysql/portal/", "", 0o750, MYSQL),
    (
        "/var/lib/mysql/portal/db.opt",
        "default-character-set=utf8\ndefault-collation=utf8_general_ci\n",
        0o640,
        MYSQL,
    ),
    ("/var/lib/redis/", "", 0o750, REDIS),
    ("/var/log/nginx/", "", 0o755, (0, ADM_GID)),
    (
        "/var/log/nginx/access.log",
        "",
        0o640,
        (WWW_DATA.0, ADM_GID),
    ),
    ("/var/log/nginx/error.log", "", 0o640, (WWW_DATA.0, ADM_GID)),
    ("/var/log/mysql/", "", 0o750, (MYSQL.0, ADM_GID)),
    ("/var/log/mysql/error.log", "", 0o640, (MYSQL.0, ADM_GID)),
    ("/var/log/redis/", "", 0o750, (REDIS.0, ADM_GID)),
    ("/var/log/redis/redis-server.log", "", 0o640, REDIS),
];

const INDEX: &str = r#"<?php
require __DIR__ . '/app/config.php';
require __DIR__ . '/app/db.php';

session_name('portal_session');
session_start();

$path = parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH);

if ($path === '/login' && $_SERVER['REQUEST_METHOD'] === 'POST') {
    $stmt = db()->prepare('SELECT id, name, password_hash, role FROM users WHERE email = ?');
    $stmt->execute([$_POST['email'] ?? '']);
    $user = $stmt->fetch();
    if ($user && password_verify($_POST['password'] ?? '', $user['password_hash'])) {
        $_SESSION['user'] = $user;
        header('Location: /admin');
        exit;
    }
    $error = 'Wrong email or password.';
}

if (empty($_SESSION['user']) && $path !== '/login') {
    header('Location: /login');
    exit;
}

// TODO: check the file type before this goes anywhere near a customer
if ($path === '/admin/files' && !empty($_FILES['file'])) {
    move_uploaded_file($_FILES['file']['tmp_name'], __DIR__ . '/uploads/' . $_FILES['file']['name']);
}

require __DIR__ . '/app/pages.php';
"#;

const PAGES: &str = r#"<?php
$tables = ['/admin/users' => 'users', '/admin/orders' => 'orders', '/admin/settings' => 'settings'];

if ($path === '/admin/export') {
    header('Content-Type: application/sql');
    passthru('mysqldump ' . escapeshellarg($_ENV['DB_DATABASE']));
    exit;
}

$rows = isset($tables[$path])
    ? db()->query('SELECT * FROM ' . $tables[$path])->fetchAll(PDO::FETCH_ASSOC)
    : [];

foreach ($rows as $row) {
    echo '<tr><td>' . implode('</td><td>', array_map('htmlspecialchars', $row)) . "</td></tr>\n";
}
"#;

const CONFIG: &str = r#"<?php
foreach (file(__DIR__ . '/../.env', FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) as $line) {
    [$key, $value] = explode('=', $line, 2);
    $_ENV[$key] = $value;
}
"#;

const DB: &str = r#"<?php
function db(): PDO
{
    static $pdo;
    return $pdo ??= new PDO(
        "mysql:host={$_ENV['DB_HOST']};dbname={$_ENV['DB_DATABASE']};charset=utf8",
        $_ENV['DB_USERNAME'],
        $_ENV['DB_PASSWORD'],
        [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]
    );
}
"#;

const NGINX: &str = "user www-data;
worker_processes auto;
pid /run/nginx.pid;
include /etc/nginx/modules-enabled/*.conf;

events {
\tworker_connections 768;
}

http {
\tsendfile on;
\ttcp_nopush on;
\ttypes_hash_max_size 2048;
\tinclude /etc/nginx/mime.types;
\tdefault_type application/octet-stream;
\taccess_log /var/log/nginx/access.log;
\terror_log /var/log/nginx/error.log;
\tgzip on;
\tinclude /etc/nginx/conf.d/*.conf;
\tinclude /etc/nginx/sites-enabled/*;
}
";

const MIME: &str = "types {
    text/html html htm;
    text/css css;
    application/javascript js;
    image/png png;
    image/jpeg jpeg jpg;
    application/pdf pdf;
}
";

const FASTCGI: &str = "fastcgi_split_path_info ^(.+?\\.php)(/.*)$;
try_files $fastcgi_script_name =404;
fastcgi_index index.php;
include fastcgi.conf;
";

const NGINX_SITE: &str = "server {
\tlisten 80 default_server;
\tlisten [::]:80 default_server;
\troot /var/www/portal;
\tindex index.php;
\tserver_name _;
\tclient_max_body_size 32m;

\tlocation / {
\t\ttry_files $uri /index.php?$query_string;
\t}

\tlocation ~ \\.php$ {
\t\tinclude snippets/fastcgi-php.conf;
\t\tfastcgi_pass unix:/run/php/php8.1-fpm.sock;
\t}
}
";

const FPM: &str = "[global]
pid = /run/php/php8.1-fpm.pid
error_log = /var/log/php8.1-fpm.log
include=/etc/php/8.1/fpm/pool.d/*.conf
";

const FPM_POOL: &str = "[www]
user = www-data
group = www-data
listen = /run/php/php8.1-fpm.sock
listen.owner = www-data
listen.group = www-data
pm = dynamic
pm.max_children = 5
pm.start_servers = 2
pm.min_spare_servers = 1
pm.max_spare_servers = 3
";

const MY_CNF: &str = "!includedir /etc/mysql/conf.d/
!includedir /etc/mysql/mysql.conf.d/
";

const MYSQLD_CNF: &str = "[mysqld]
pid-file\t= /var/run/mysqld/mysqld.pid
socket\t\t= /var/run/mysqld/mysqld.sock
datadir\t\t= /var/lib/mysql
log-error\t= /var/log/mysql/error.log
# reporting box connects from outside
bind-address\t= ::
symbolic-links=0
";

const REDIS_CONF: &str = "bind 0.0.0.0 ::
protected-mode no
port 6379
tcp-backlog 511
daemonize yes
supervised systemd
pidfile /run/redis/redis-server.pid
loglevel notice
logfile /var/log/redis/redis-server.log
databases 16
save 3600 1 300 100 60 10000
dbfilename dump.rdb
dir /var/lib/redis
";
