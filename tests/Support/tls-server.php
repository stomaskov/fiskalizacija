<?php

/*
 * A local HTTPS server for the transport tests: php tls-server.php <cert-and-key.pem> <reply-file>
 *
 * Prints the port it listens on, then answers every request with HTTP 200 and the reply file,
 * until it is killed. A client that rejects the certificate fails the handshake, which only
 * ends that connection.
 */

[, $certificate, $replyFile] = $argv;

$context = stream_context_create(['ssl' => ['local_cert' => $certificate]]);
$server = stream_socket_server('tls://127.0.0.1:0', $errno, $error, STREAM_SERVER_BIND | STREAM_SERVER_LISTEN, $context);
if ($server === false) {
    fwrite(STDERR, "cannot listen: $error\n");
    exit(1);
}

echo parse_url('tcp://' . stream_socket_get_name($server, false), PHP_URL_PORT), "\n";
fflush(STDOUT);

$reply = file_get_contents($replyFile);

while (true) {
    $connection = @stream_socket_accept($server, -1);
    if ($connection === false) {
        continue;
    }

    $head = '';
    while (!str_contains($head, "\r\n\r\n") && ($line = fgets($connection)) !== false) {
        $head .= $line;
    }
    if (preg_match('/^Content-Length:\s*(\d+)/mi', $head, $match) && (int) $match[1] > 0) {
        fread($connection, (int) $match[1]);
    }

    fwrite($connection, "HTTP/1.1 200 OK\r\nContent-Type: text/xml\r\nContent-Length: " . strlen($reply)
        . "\r\nConnection: close\r\n\r\n" . $reply);
    fclose($connection);
}
