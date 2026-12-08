<?php

use Nticaric\Fiskalizacija\Fiskalizacija;
use Nticaric\Fiskalizacija\ReplySignature;
use Nticaric\Fiskalizacija\Tests\Support\TestPki;

/**
 * The signature check on CIS replies, run against a real production reply
 * (tests/fixtures/README.md) so that canonicalization and the reference are checked against
 * what CIS actually signs, not against this library's own idea of it.
 *
 * Nothing here may make a reply fail: CIS has recorded the receipt by the time it answers.
 * The check reports, and parseResponse() returns the JIR whatever the report says.
 */
class ReplySignatureTest extends \PHPUnit\Framework\TestCase
{
    private const FIXTURES = __DIR__ . '/fixtures';

    /** 12 December 2025 10:00 UTC, the hour the fixture was signed, inside its certificate's validity. */
    private const SIGNED_AT = 1765533600;

    private const TNS = 'http://www.apis-it.hr/fin/2012/types/f73';

    private ?TestPki $pki = null;
    private string $certificatePath = '';

    protected function tearDown(): void
    {
        $this->pki?->remove();

        if ($this->certificatePath !== '' && file_exists($this->certificatePath)) {
            unlink($this->certificatePath);
        }
    }

    public function testARealProductionReplyIsVerified()
    {
        $this->assertNull($this->production()->check($this->reply(), self::SIGNED_AT));
    }

    public function testAChangedJirIsCaught()
    {
        $reply = $this->reply();
        $reply->getElementsByTagNameNS(self::TNS, 'Jir')->item(0)->textContent = '00000000-0000-0000-0000-000000000000';

        $this->assertSame('the reply was changed after it was signed', $this->production()->check($reply, self::SIGNED_AT));
    }

    public function testAChangedSignatureValueIsCaught()
    {
        $reply = $this->reply();
        $value = $reply->getElementsByTagName('SignatureValue')->item(0);
        $bytes = base64_decode($value->textContent);
        $bytes[10] = chr(ord($bytes[10]) ^ 1);
        $value->textContent = base64_encode($bytes);

        $this->assertSame('the signature does not match the signed information', $this->production()->check($reply, self::SIGNED_AT));
    }

    /** The JIR a caller reads is the document's first; a forged one ahead of the signed reply must not pass. */
    public function testAJirAheadOfTheSignedReplyIsCaught()
    {
        $xml = str_replace(
            '<soap:Body>',
            '<soap:Header><tns:Jir xmlns:tns="' . self::TNS . '">forged</tns:Jir></soap:Header><soap:Body>',
            $this->replyXml()
        );

        $this->assertSame('forged', $this->fiskalizacija()->parseResponse($xml, 200)['jir'], 'The attack must reach the JIR a caller reads.');
        $this->assertSame('the JIR is outside the signed reply', $this->production()->check($this->load($xml), self::SIGNED_AT));
    }

    /** The genuine signed reply moved aside, and a forged one put where a caller reads. */
    public function testASignedReplyMovedOutOfTheBodyIsCaught()
    {
        $reply = $this->reply();
        $body = $reply->getElementsByTagNameNS('http://schemas.xmlsoap.org/soap/envelope/', 'Body')->item(0);
        $genuine = $body->firstElementChild;

        $header = $reply->createElementNS('http://schemas.xmlsoap.org/soap/envelope/', 'soap:Header');
        $reply->documentElement->insertBefore($header, $body);
        $header->appendChild($genuine);

        $forged = $reply->createElementNS(self::TNS, 'tns:RacunOdgovor');
        $forged->appendChild($reply->createElementNS(self::TNS, 'tns:Jir', 'forged'));
        $body->appendChild($forged);

        $this->assertSame('the signature is not on the reply element', $this->production()->check($reply, self::SIGNED_AT));
    }

    public function testAnUnsignedReplyIsReported()
    {
        $this->assertSame('the reply is not signed', $this->production()->check($this->load($this->unsignedReplyXml()), self::SIGNED_AT));
    }

    public function testASignerOutsideItsValidityIsCaught()
    {
        $this->assertSame(
            'the signing certificate is not valid at 2026-12-08 00:00:00 UTC',
            $this->production()->check($this->reply(), gmmktime(0, 0, 0, 12, 8, 2026))
        );
    }

    /**
     * Re-signed with a key and certificate that name fiskalcis and the tax administration
     * but come from another CA. The signature itself is valid, so only the CA check stands
     * between this and a forged reply.
     */
    public function testACertificateNamingFiskalcisFromAnotherCaIsCaught()
    {
        [$certificate, $key] = $this->pki()->issue($this->fiskalcisSubject(), 'signer');
        $reply = $this->resign($this->reply(), $certificate, $key);

        $this->assertNull(
            (new ReplySignature($this->pki()->caFile(), 'fiskalcis', Fiskalizacija::TAX_ADMINISTRATION_ORGANIZATION_ID))->check($reply, time()),
            'The re-signed reply must be valid in itself, or this test proves nothing about the CA check.'
        );
        $this->assertSame('the signing certificate was not issued by a trusted FINA CA', $this->production()->check($reply, time()));
    }

    /** A signer still within its own dates, from a CA past its own. */
    public function testASignerFromAnExpiredCaIsCaught()
    {
        $this->pki = new TestPki('Short-lived CA', 1);
        [$certificate, $key] = $this->pki->issue($this->fiskalcisSubject(), 'signer');
        $reply = $this->resign($this->reply(), $certificate, $key);
        $check = new ReplySignature($this->pki->caFile(), 'fiskalcis', Fiskalizacija::TAX_ADMINISTRATION_ORGANIZATION_ID);
        $inAWeek = time() + 7 * 86400;

        $this->assertNull($check->check($reply, time()), 'Valid while the CA is, or this test proves nothing.');
        $this->assertSame(
            'the CA that issued the signing certificate is not valid at ' . gmdate('Y-m-d H:i:s', $inAWeek) . ' UTC',
            $check->check($reply, $inAWeek)
        );
    }

    public function testASignerWithTwoNamesIsCaught()
    {
        [$certificate, $key] = $this->pki()->issue(['commonName' => ['fiskalcis', 'someone else']] + $this->fiskalcisSubject(), 'signer');
        $reply = $this->resign($this->reply(), $certificate, $key);
        $check = new ReplySignature($this->pki()->caFile(), 'fiskalcis', Fiskalizacija::TAX_ADMINISTRATION_ORGANIZATION_ID);

        $this->assertSame('the reply is signed by "fiskalcis, someone else", not fiskalcis', $check->check($reply, time()));
    }

    /**
     * The guarantee parseResponse() relies on: whatever goes wrong inside the check comes
     * back as a problem, never as an exception that would lose the JIR. Forced here by
     * corrupting the CA list the check reads.
     */
    public function testAFailureInsideTheCheckIsReportedNotThrown()
    {
        $check = $this->production();
        $authorities = new ReflectionProperty(ReplySignature::class, 'authorities');
        if (PHP_VERSION_ID < 80100) {
            $authorities->setAccessible(true); // a no-op since PHP 8.1, deprecated in 8.5
        }
        $authorities->setValue($check, [new stdClass()]);

        $this->assertStringStartsWith('the check itself failed: ', $check->check($this->reply(), self::SIGNED_AT));
    }

    public function testASignerWithAnotherNameIsCaught()
    {
        [$certificate, $key] = $this->pki()->issue(['commonName' => 'someone else'] + $this->fiskalcisSubject(), 'signer');
        $reply = $this->resign($this->reply(), $certificate, $key);
        $check = new ReplySignature($this->pki()->caFile(), 'fiskalcis', Fiskalizacija::TAX_ADMINISTRATION_ORGANIZATION_ID);

        $this->assertSame('the reply is signed by "someone else", not fiskalcis', $check->check($reply, time()));
    }

    public function testASignerForAnotherOrganizationIsCaught()
    {
        [$certificate, $key] = $this->pki()->issue(['organizationIdentifier' => 'HR00000000001'] + $this->fiskalcisSubject(), 'signer');
        $reply = $this->resign($this->reply(), $certificate, $key);
        $check = new ReplySignature($this->pki()->caFile(), 'fiskalcis', Fiskalizacija::TAX_ADMINISTRATION_ORGANIZATION_ID);

        $this->assertSame('the signing certificate does not name HR18683136487', $check->check($reply, time()));
    }

    /** What the tax administration signs with now passes; the reply above was signed by its predecessor. */
    public function testTheCurrentFiskalcisCertificateIsAccepted()
    {
        $this->assertNull($this->production()->signerProblem(
            file_get_contents(self::FIXTURES . '/fiskalcis-2026-08.pem'),
            gmmktime(12, 0, 0, 12, 8, 2026)
        ));
    }

    public function testAnUnreadableCertificateIsReportedNotThrown()
    {
        $reply = $this->reply();
        $reply->getElementsByTagName('X509Certificate')->item(0)->textContent = 'not a certificate';

        $this->assertSame('the signing certificate cannot be read', $this->production()->check($reply, self::SIGNED_AT));
    }

    public function testParseResponseReportsTheCheckAndStillReturnsTheJir()
    {
        $parsed = $this->fiskalizacija()->parseResponse($this->replyXml(), 200);

        $this->assertSame('a70a985a-8882-4390-83e6-3a091970ed99', $parsed['jir']);
        $this->assertFalse($parsed['signature']['verified']);
        $this->assertStringStartsWith('the signing certificate is not valid at', $parsed['signature']['problem']);
    }

    public function testParseResponseReturnsTheJirOfAnUnsignedReply()
    {
        $parsed = $this->fiskalizacija()->parseResponse($this->unsignedReplyXml(), 200);

        $this->assertSame('11111111-2222-3333-4444-555555555555', $parsed['jir']);
        $this->assertSame(['verified' => false, 'problem' => 'the reply is not signed'], $parsed['signature']);
    }

    public function testDemoModeExpectsTheDemoSigner()
    {
        $parsed = $this->fiskalizacija(demo: true)->parseResponse($this->replyXml(), 200);

        $this->assertSame('the reply is signed by "fiskalcis", not fiskalcistest', $parsed['signature']['problem']);
    }

    private function production(): ReplySignature
    {
        return new ReplySignature(Fiskalizacija::PRODUCTION_CA_FILE, 'fiskalcis', Fiskalizacija::TAX_ADMINISTRATION_ORGANIZATION_ID);
    }

    private function fiskalcisSubject(): array
    {
        return [
            'countryName' => 'HR',
            'organizationName' => 'REPUBLIKA HRVATSKA MINISTARSTVO FINANCIJA',
            'organizationIdentifier' => Fiskalizacija::TAX_ADMINISTRATION_ORGANIZATION_ID,
            'localityName' => 'ZAGREB',
            'commonName' => 'fiskalcis',
        ];
    }

    /** Signs the reply's SignedInfo again with $key, and puts $certificate in its KeyInfo. */
    private function resign(DOMDocument $reply, string $certificate, OpenSSLAsymmetricKey $key): DOMDocument
    {
        $signedInfo = $reply->getElementsByTagName('SignedInfo')->item(0);
        openssl_sign($signedInfo->C14N(false, false), $signature, $key, OPENSSL_ALGO_SHA1);

        $reply->getElementsByTagName('SignatureValue')->item(0)->textContent = base64_encode($signature);
        $reply->getElementsByTagName('X509Certificate')->item(0)->textContent
            = preg_replace('/-----[A-Z ]+-----|\s+/', '', $certificate);

        return $reply;
    }

    private function reply(): DOMDocument
    {
        return $this->load($this->replyXml());
    }

    private function replyXml(): string
    {
        return file_get_contents(self::FIXTURES . '/cis-reply-2025-12-12.xml');
    }

    private function unsignedReplyXml(): string
    {
        return '<?xml version="1.0" encoding="UTF-8"?>'
            . '<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body>'
            . '<tns:RacunOdgovor Id="reply" xmlns:tns="' . self::TNS . '"><tns:Zaglavlje>'
            . '<tns:IdPoruke>6f2a1c3e-0d4b-4e5f-8a9b-0c1d2e3f4a5b</tns:IdPoruke>'
            . '<tns:DatumVrijeme>08.12.2026T12:00:00</tns:DatumVrijeme></tns:Zaglavlje>'
            . '<tns:Jir>11111111-2222-3333-4444-555555555555</tns:Jir></tns:RacunOdgovor>'
            . '</soap:Body></soap:Envelope>';
    }

    private function load(string $xml): DOMDocument
    {
        $document = new DOMDocument();
        $document->loadXML($xml);

        return $document;
    }

    private function pki(): TestPki
    {
        return $this->pki ??= new TestPki();
    }

    private function fiskalizacija(bool $demo = false): Fiskalizacija
    {
        $this->pki ??= new TestPki();
        [$certificate, $key] = $this->pki->issue(['commonName' => 'test.example'], 'signer');
        openssl_pkcs12_export($certificate, $pkcs12, $key, 'secret');

        $this->certificatePath = sys_get_temp_dir() . '/fiskal-' . bin2hex(random_bytes(6)) . '.p12';
        file_put_contents($this->certificatePath, $pkcs12);

        return new Fiskalizacija($this->certificatePath, 'secret', 'TLS', $demo);
    }
}
