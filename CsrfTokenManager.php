<?php declare(strict_types=1);
/*
 * This file is part of Ender\Csrf.
 *
 * Copyright (c) Galactic-Shrine <support@galactic-shrine.com> and Contributors
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */
namespace GalacticShrine\Ender\Csrf;

use GalacticShrine\Translation\Contracts\ExceptionMessages;
use Closure;
use GalacticShrine\Ender\Session\Session;
use InvalidArgumentException;

/** 
 * One-time, per-form-purpose synchronizer tokens kept server-side in the session.
 * 
 * Jetons de synchronisation à usage unique, par objectif de formulaire, conservés côté serveur dans la session.
 */
final class CsrfTokenManager {

    /** @param ?Closure():int $Clock */
    public function __construct(private readonly int $Lifetime = 7200, private readonly ?Closure $Clock = null) {

        if ($Lifetime < 1) {

            throw ExceptionMessages::Attach(
                new InvalidArgumentException('CSRF lifetime must be positive.'),
                'ender.csrf.lifetime_invalid',
            );
        }
    }

    public function Generate(Session $Session, string $Purpose): string {

        $Key = $this->Key($Purpose);
        $Token = bin2hex(random_bytes(32));
        $Session->Set($Key, ['hash' => hash('sha256', $Token), 'expires' => $this->Now() + $this->Lifetime]);

        return $Token;
    }

    public function IsValid(Session $Session, string $Purpose, string $Token): bool {

        $Entry = $Session->Get($this->Key($Purpose));

        return is_array($Entry)
            && is_string($Entry['hash'] ?? null)
            && is_int($Entry['expires'] ?? null)
            && $Entry['expires'] > $this->Now()
            && preg_match('/\A[a-f0-9]{64}\z/D', $Token) === 1
            && hash_equals($Entry['hash'], hash('sha256', $Token));
    }

    public function Consume(Session $Session, string $Purpose, string $Token): bool {

        if (!$this->IsValid($Session, $Purpose, $Token)) {

            return false;
        }

        $Session->Remove($this->Key($Purpose));

        return true;
    }

    private function Key(string $Purpose): string {

        if ($Purpose === '' || strlen($Purpose) > 256) {

            throw ExceptionMessages::Attach(
                new InvalidArgumentException('Invalid CSRF purpose.'),
                'ender.csrf.purpose_invalid',
            );
        }

        return '__ender.csrf.' . hash('sha256', $Purpose);
    }

    private function Now(): int {
        
        return $this->Clock === null ? time() : ($this->Clock)();
    }
}
