<?php

namespace Nticaric\Fiskalizacija\Tests\Support;

use OpenSSLAsymmetricKey;
use OpenSSLCertificate;

/**
 * A throwaway certificate authority, and certificates it issues, for tests that need real
 * TLS or real signatures. Everything is written under one temporary directory that remove()
 * deletes.
 */
final class TestPki
{
    private const CONFIG = <<<'CNF'
        [req]
        distinguished_name = dn
        [dn]
        [ca]
        basicConstraints = critical, CA:TRUE
        keyUsage = critical, keyCertSign, cRLSign
        subjectKeyIdentifier = hash
        [server_local]
        basicConstraints = critical, CA:FALSE
        keyUsage = critical, digitalSignature, keyEncipherment
        extendedKeyUsage = serverAuth
        subjectAltName = IP:127.0.0.1
        [server_other_host]
        basicConstraints = critical, CA:FALSE
        keyUsage = critical, digitalSignature, keyEncipherment
        extendedKeyUsage = serverAuth
        subjectAltName = DNS:other.example
        [signer]
        basicConstraints = critical, CA:FALSE
        keyUsage = critical, digitalSignature
        CNF;

    private string $directory;
    private string $config;
    private OpenSSLAsymmetricKey $caKey;
    private OpenSSLCertificate $caCertificate;
    private int $serial = 1;

    /** @param int $caDays How long the CA is valid. Its certificates are valid for a year regardless. */
    public function __construct(string $caName = 'Test CA', int $caDays = 3650)
    {
        $this->directory = sys_get_temp_dir() . '/fiskal-pki-' . bin2hex(random_bytes(6));
        mkdir($this->directory, 0700);
        $this->config = $this->directory . '/openssl.cnf';
        file_put_contents($this->config, self::CONFIG);

        $this->caKey = $this->newKey();
        $csr = openssl_csr_new(['commonName' => $caName], $this->caKey, $this->options('ca'));
        $this->caCertificate = openssl_csr_sign($csr, null, $this->caKey, $caDays, $this->options('ca'), $this->serial++);
    }

    /** The CA's certificate, as a PEM file curl or ReplySignature can trust. */
    public function caFile(): string
    {
        $path = $this->directory . '/ca.pem';
        openssl_x509_export_to_file($this->caCertificate, $path);

        return $path;
    }

    /**
     * A certificate this CA issued, and its key.
     *
     * @param string $profile One of the CONFIG sections: server_local, server_other_host, signer.
     * @return array{0: string, 1: OpenSSLAsymmetricKey} The certificate as PEM, and its key.
     */
    public function issue(array $subject, string $profile): array
    {
        $key = $this->newKey();
        $csr = openssl_csr_new($subject, $key, $this->options($profile));
        $certificate = openssl_csr_sign($csr, $this->caCertificate, $this->caKey, 365, $this->options($profile), $this->serial++);
        openssl_x509_export($certificate, $pem);

        return [$pem, $key];
    }

    /** A PEM file with a server certificate and its key, the form PHP's TLS server reads. */
    public function serverFile(string $profile = 'server_local'): string
    {
        [$certificate, $key] = $this->issue(['commonName' => 'test server'], $profile);
        openssl_pkey_export($key, $keyPem);

        $path = $this->directory . '/' . $profile . '-' . $this->serial . '.pem';
        file_put_contents($path, $certificate . $keyPem);

        return $path;
    }

    public function remove(): void
    {
        foreach (glob($this->directory . '/*') as $file) {
            unlink($file);
        }
        rmdir($this->directory);
    }

    private function newKey(): OpenSSLAsymmetricKey
    {
        return openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
    }

    private function options(string $extensions): array
    {
        return ['config' => $this->config, 'x509_extensions' => $extensions, 'digest_alg' => 'sha256'];
    }
}
