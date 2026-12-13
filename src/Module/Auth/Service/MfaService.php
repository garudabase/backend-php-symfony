<?php

declare(strict_types=1);

namespace App\Module\Auth\Service;

use OTPHP\TOTP;

final class MfaService
{
    /**
     * @return non-empty-string
     */
    public function generateSecret(): string
    {
        return TOTP::generate()->getSecret();
    }

    /**
     * @param non-empty-string $secret
     * @param non-empty-string $email
     * @param non-empty-string $issuer
     */
    public function getProvisioningUri(string $secret, string $email, string $issuer = 'GarudaBase'): string
    {
        $totp = TOTP::createFromSecret($secret);
        $totp->setLabel($email);
        $totp->setIssuer($issuer);

        return $totp->getProvisioningUri();
    }

    public function verifyCode(string $secret, string $code): bool
    {
        if ($secret === '' || preg_match('/^\d{6}$/', $code) !== 1) {
            return false;
        }

        return TOTP::createFromSecret($secret)->verify($code, null, 1);
    }
}
