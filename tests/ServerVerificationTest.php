<?php

use Nticaric\Fiskalizacija\Fiskalizacija;
use Nticaric\Fiskalizacija\Tests\Support\TestPki;
use Nticaric\Fiskalizacija\TransportException;

/**
 * Which servers sendSoap() will talk to.
 *
 * Until 1.0.11 curl ran with CURLOPT_SSL_VERIFYPEER off, so anyone on the network path could
 * answer in CIS's place with a self-signed certificate and hand back a JIR the tax
 * administration never issued. Now only FINA's CAs are trusted, from bundles shipped in
 * resources/ca: not the CIS certificate itself, which is replaced every six to twelve months,
 * and not the system's CAs, any of which could issue a certificate for the CIS host.
 *
 * The transport tests run real curl against a local TLS server (tests/Support/tls-server.php),
 * because what matters is what curl does with these options, not that they are set.
 */
class ServerVerificationTest extends \PHPUnit\Framework\TestCase
{
    private const PRODUCTION_FINGERPRINTS = [
        // Fina Root CA, valid to 24 November 2035
        '5ab4fcdb180b5b6af0d262a2375a2c77d25602015d96648756611e2e78c53ad3',
        // Fina RDC 2020, valid to 25 November 2030
        '4140b70629fda4b8a36fd53fb0aa53237157869931b8b2308fd05df3ff7d78ab',
        // Fina RDC 2025, valid to 4 November 2035
        'ecd2605cfe4a0b27abeb670513850cb048e486815cce4bdfbf698ad82403c2fe',
    ];

    private const DEMO_FINGERPRINTS = [
        // Fina Demo Root CA, valid to 18 March 2034
        'a0628e66bcfc6ded7b6d8457df57ad5477ee55b7d6e1161e25212bd5b1b1e14d',
        // Fina Demo CA 2020, valid to 31 July 2030
        '9771586d69dca73d70e196b7aa059def3d47b2de4bc080e738e5b1bc8a105bd2',
    ];

    private const REPLY = '<?xml version="1.0" encoding="UTF-8"?>'
        . '<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body>'
        . '<tns:RacunOdgovor Id="reply" xmlns:tns="http://www.apis-it.hr/fin/2012/types/f73"><tns:Zaglavlje>'
        . '<tns:IdPoruke>6f2a1c3e-0d4b-4e5f-8a9b-0c1d2e3f4a5b</tns:IdPoruke>'
        . '<tns:DatumVrijeme>08.12.2026T12:00:00</tns:DatumVrijeme></tns:Zaglavlje>'
        . '<tns:Jir>11111111-2222-3333-4444-555555555555</tns:Jir></tns:RacunOdgovor>'
        . '</soap:Body></soap:Envelope>';

    private ?TestPki $pki = null;

    /** @var resource|null */
    private $server = null;

    /** @var string[] */
    private array $files = [];

    protected function tearDown(): void
    {
        if (is_resource($this->server)) {
            proc_terminate($this->server);
            proc_close($this->server);
        }

        $this->pki?->remove();

        foreach ($this->files as $file) {
            if (file_exists($file)) {
                unlink($file);
            }
        }
    }

    public function testCurlTrustsFinasProductionCasAndNothingElse()
    {
        $options = $this->fiskalizacija()->curlOptions('<payload/>');

        $this->assertTrue($options[CURLOPT_SSL_VERIFYPEER]);
        $this->assertSame(2, $options[CURLOPT_SSL_VERIFYHOST]);
        $this->assertSame(Fiskalizacija::PRODUCTION_CA_FILE, $options[CURLOPT_CAINFO]);
        $this->assertFileExists($options[CURLOPT_CAINFO]);
        $this->assertSame(
            Fiskalizacija::CA_DIRECTORY,
            $options[CURLOPT_CAPATH] ?? null,
            'Without its own CA directory curl also trusts the system CAs (/etc/ssl/certs on Debian and Ubuntu).'
        );
    }

    /** OpenSSL reads only files named <hash>.<n> from a CA directory; there must be none. */
    public function testTheCaDirectoryHoldsNoHashedCertificates()
    {
        $this->assertDirectoryExists(Fiskalizacija::CA_DIRECTORY);
        $this->assertSame([], preg_grep('/^[0-9a-f]{8}\.r?\d+$/', scandir(Fiskalizacija::CA_DIRECTORY)));
    }

    public function testDemoModeTrustsFinasDemoCas()
    {
        $options = $this->fiskalizacija(true)->curlOptions('<payload/>');

        $this->assertTrue($options[CURLOPT_SSL_VERIFYPEER]);
        $this->assertSame(Fiskalizacija::DEMO_CA_FILE, $options[CURLOPT_CAINFO]);
        $this->assertSame(Fiskalizacija::CA_DIRECTORY, $options[CURLOPT_CAPATH]);
    }

    public function testVerificationCanBeTurnedOff()
    {
        $fis = $this->fiskalizacija();
        $fis->disableServerVerification();

        $options = $fis->curlOptions('<payload/>');

        $this->assertFalse($options[CURLOPT_SSL_VERIFYPEER]);
        $this->assertArrayNotHasKey(CURLOPT_CAINFO, $options);
        $this->assertArrayNotHasKey(CURLOPT_CAPATH, $options);
    }

    /** A changed bundle fails here, so that a CA is added or replaced on purpose, with its source checked. */
    public function testTheProductionBundleIsExactlyFinasCas()
    {
        $this->assertSame(self::PRODUCTION_FINGERPRINTS, $this->fingerprints(Fiskalizacija::PRODUCTION_CA_FILE));
    }

    public function testTheDemoBundleIsExactlyFinasDemoCas()
    {
        $this->assertSame(self::DEMO_FINGERPRINTS, $this->fingerprints(Fiskalizacija::DEMO_CA_FILE));
    }

    /** A year's warning to ship the CA that replaces an expiring one, before CIS needs it. */
    public function testNoBundledCaExpiresWithinAYear()
    {
        foreach ([Fiskalizacija::PRODUCTION_CA_FILE, Fiskalizacija::DEMO_CA_FILE] as $bundle) {
            foreach ($this->certificates($bundle) as $certificate) {
                $parsed = openssl_x509_parse($certificate);

                $this->assertGreaterThan(
                    time() + 365 * 86400,
                    $parsed['validTo_time_t'],
                    $parsed['subject']['CN'] . ' expires on ' . gmdate('Y-m-d', $parsed['validTo_time_t'])
                    . '. Add the CA FINA issues from next to ' . basename($bundle) . '.'
                );
            }
        }
    }

    /**
     * The certificates the tax administration published: CIS's server certificate before and
     * after the switch of 17 December 2026, and the fiskalcis certificate that signs replies.
     * Checked by signature, not by date, so the test outlives them.
     */
    public function testTheTaxAdministrationsCertificatesWereIssuedByABundledCa()
    {
        foreach (['cis.porezna-uprava.hr-2025-12.pem', 'cis.porezna-uprava.hr-2026-12.pem', 'fiskalcis-2026-08.pem'] as $fixture) {
            $certificate = file_get_contents(__DIR__ . '/fixtures/' . $fixture);
            $issuers = array_filter(
                $this->certificates(Fiskalizacija::PRODUCTION_CA_FILE),
                fn (string $authority) => openssl_x509_verify($certificate, openssl_pkey_get_public($authority)) === 1
            );

            $this->assertCount(1, $issuers, $fixture);
        }
    }

    /**
     * The attack this closes: a server whose certificate names the host but comes from
     * another CA. curl refuses it in the handshake, before a byte of the receipt is written,
     * so the failure is retryable and cannot have left a receipt at CIS.
     */
    public function testAServerFromAnotherCaIsRefusedBeforeAnythingIsSent()
    {
        $e = $this->sendExpectingFailure($this->fiskalizacija(), $this->startServer($this->pki()->serverFile()));

        $this->assertSame(CURLE_SSL_CACERT, $e->getCurlErrno(), $e->getMessage());
        $this->assertSame(0, $e->getRequestSize());
        $this->assertFalse($e->isIndeterminate(), 'Nothing was sent, so the receipt must stay retryable.');
    }

    /** The other half: the CA file is what curl trusts, so a server from it is accepted. */
    public function testAServerFromATrustedCaIsAccepted()
    {
        $fis = $this->fiskalizacija();
        $this->setPrivate($fis, 'caFile', $this->pki()->caFile());
        $this->setPrivate($fis, 'url', $this->startServer($this->pki()->serverFile()));

        $this->assertSame('11111111-2222-3333-4444-555555555555', $fis->sendSoap('<payload/>')['jir']);
    }

    public function testACertificateForAnotherHostIsRefused()
    {
        $fis = $this->fiskalizacija();
        $this->setPrivate($fis, 'caFile', $this->pki()->caFile());

        $e = $this->sendExpectingFailure($fis, $this->startServer($this->pki()->serverFile('server_other_host')));

        $this->assertSame(CURLE_SSL_CACERT, $e->getCurlErrno(), $e->getMessage());
        $this->assertSame(0, $e->getRequestSize());
    }

    /** The escape hatch does what it says: the same untrusted server is accepted. */
    public function testWithVerificationOffAServerFromAnotherCaIsAccepted()
    {
        $fis = $this->fiskalizacija();
        $fis->disableServerVerification();
        $this->setPrivate($fis, 'url', $this->startServer($this->pki()->serverFile()));

        $this->assertSame('11111111-2222-3333-4444-555555555555', $fis->sendSoap('<payload/>')['jir']);
    }

    private function sendExpectingFailure(Fiskalizacija $fis, string $url): TransportException
    {
        $this->setPrivate($fis, 'url', $url);

        try {
            $fis->sendSoap('<payload/>');
        } catch (TransportException $e) {
            return $e;
        }

        $this->fail('sendSoap() should have thrown a TransportException.');
    }

    /** Starts tests/Support/tls-server.php with $certificate and returns its URL. */
    private function startServer(string $certificate): string
    {
        $reply = $this->temporaryFile(self::REPLY);

        $this->server = proc_open(
            [PHP_BINARY, __DIR__ . '/Support/tls-server.php', $certificate, $reply],
            [1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
            $pipes
        );
        $this->assertIsResource($this->server);

        stream_set_timeout($pipes[1], 10);
        $port = (int) fgets($pipes[1]);
        if ($port === 0) {
            // Read only now: the pipe stays open, and a read blocks, while the server runs.
            proc_terminate($this->server);
            $this->fail('The TLS server did not start: ' . stream_get_contents($pipes[2]));
        }

        return 'https://127.0.0.1:' . $port . '/';
    }

    private function setPrivate(Fiskalizacija $fis, string $name, string $value): void
    {
        $property = new ReflectionProperty(Fiskalizacija::class, $name);
        if (PHP_VERSION_ID < 80100) {
            $property->setAccessible(true); // a no-op since PHP 8.1, deprecated in 8.5
        }
        $property->setValue($fis, $value);
    }

    /** @return string[] SHA-256 fingerprints, lower-case hex, in the bundle's order. */
    private function fingerprints(string $bundle): array
    {
        return array_map(fn (string $pem) => openssl_x509_fingerprint($pem, 'sha256'), $this->certificates($bundle));
    }

    /** @return string[] */
    private function certificates(string $bundle): array
    {
        preg_match_all('/-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----/s', file_get_contents($bundle), $matches);

        return $matches[0];
    }

    private function pki(): TestPki
    {
        return $this->pki ??= new TestPki();
    }

    private function fiskalizacija(bool $demo = false): Fiskalizacija
    {
        [$certificate, $key] = $this->pki()->issue(['commonName' => 'test.example'], 'signer');
        openssl_pkcs12_export($certificate, $pkcs12, $key, 'secret');

        return new Fiskalizacija($this->temporaryFile($pkcs12), 'secret', 'TLS', $demo);
    }

    private function temporaryFile(string $contents): string
    {
        $path = sys_get_temp_dir() . '/fiskal-' . bin2hex(random_bytes(6));
        file_put_contents($path, $contents);
        $this->files[] = $path;

        return $path;
    }
}
