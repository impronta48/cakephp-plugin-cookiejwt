<?php

declare(strict_types=1);

namespace CookieJwtAuth\Authenticator;

use Authentication\Authenticator\JwtAuthenticator;
use Authentication\Authenticator\PersistenceInterface;
use Authentication\Authenticator\Result;
use Authentication\Authenticator\ResultInterface;
use Cake\Http\Cookie\Cookie;
use Firebase\JWT\JWT;
use Firebase\JWT\Key;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;

/**
 * Autentica via header/query (comportamento standard di JwtAuthenticator) e, in
 * fallback, leggendo il JWT da un cookie. Implementa PersistenceInterface così
 * che AuthenticationComponent::logout() possa ripulire il/i cookie al logout.
 *
 * Config aggiuntive rispetto a JwtAuthenticator:
 * - cookie: nome del cookie da cui leggere il token (default 'jwt_token')
 * - clearCookies: altri nomi di cookie da invalidare al logout (es. refresh token)
 * - cookieDomain, cookiePath, cookieSecure, cookieHttpOnly, cookieSameSite:
 *   attributi usati per costruire i cookie scaduti al logout. Devono combaciare
 *   con quelli usati per impostare i cookie al login, altrimenti il browser non
 *   li rimuove.
 */
class CookieJwtAuthenticator extends JwtAuthenticator implements PersistenceInterface
{
    /**
     * Esegue l'autenticazione JWT anche da cookie.
     *
     * @param \Psr\Http\Message\ServerRequestInterface $request
     * @return \Authentication\Authenticator\ResultInterface
     */
    public function authenticate(ServerRequestInterface $request): ResultInterface
    {
        // prova il comportamento standard (header, queryParam, ecc.)
        $result = parent::authenticate($request);

        if ($result->isValid()) {
            return $result;
        }

        //  se non c'è token valido, prova a leggere dal cookie
        $cookieName = $this->getConfig('cookie') ?? 'jwt_token';
        $token = $request->getCookieParams()[$cookieName] ?? null;

        if (empty($token)) {
            return new Result(null, Result::FAILURE_CREDENTIALS_MISSING, [
                'message' => 'JWT non trovato né negli header né nel cookie'
            ]);
        }

        // Decodifica il JWT usando firebase/php-jwt
        $secret = $this->getConfig('secretKey') ?? env('JWT_SECRET');
        $algorithm = $this->getConfig('algorithm') ?? 'HS256';

        try {
            // JWT::decode ritorna stdClass -> convertiamo in array
            $decoded = JWT::decode($token, new Key($secret, $algorithm));
            $payload = (array)$decoded;
        } catch (\Throwable $e) {
            return new Result(null, Result::FAILURE_CREDENTIALS_INVALID, [
                'message' => 'Token JWT non valido o scaduto',
                'exception' => $e->getMessage()
            ]);
        }

        // 4) Identifica l'utente tramite l'identifier già caricato nel servizio
        //    getIdentifier() dovrebbe essere disponibile nell'Authenticator base
        $identifier = $this->getIdentifier();
        if (!$identifier) {
            return new Result(null, Result::FAILURE_CREDENTIALS_INVALID, [
                'message' => 'Identifier non configurato nell\'authenticator'
            ]);
        }

        // Identifier->identify si aspetta tipicamente un array di dati; passiamo il payload
        try {
            $user = $identifier->identify($payload);
        } catch (\Throwable $e) {
            return new Result(null, Result::FAILURE_IDENTITY_NOT_FOUND, [
                'message' => 'Errore durante l\'identify',
                'exception' => $e->getMessage()
            ]);
        }

        if (empty($user)) {
            return new Result(null, Result::FAILURE_IDENTITY_NOT_FOUND, [
                'message' => 'Utente non trovato per il token JWT'
            ]);
        }

        // 5) Ritorna risultato di successo
        return new Result($user, Result::SUCCESS);
    }

    /**
     * Il token JWT non viene mai persistito da questo authenticator: il cookie
     * che lo contiene è creato altrove (tipicamente nel controller di login) al
     * momento dell'emissione del token. Non c'è quindi nulla da fare qui.
     *
     * @param \Psr\Http\Message\ServerRequestInterface $request
     * @param \Psr\Http\Message\ResponseInterface $response
     * @param \ArrayAccess|array $identity
     * @return array{request: \Psr\Http\Message\ServerRequestInterface, response: \Psr\Http\Message\ResponseInterface}
     */
    public function persistIdentity(ServerRequestInterface $request, ResponseInterface $response, $identity): array
    {
        return [
            'request' => $request,
            'response' => $response,
        ];
    }

    /**
     * Invalida il cookie JWT (ed eventuali cookie collegati configurati in
     * `clearCookies`, es. refresh token) quando viene chiamato
     * `$this->Authentication->logout()`.
     *
     * @param \Psr\Http\Message\ServerRequestInterface $request
     * @param \Psr\Http\Message\ResponseInterface $response
     * @return array{request: \Psr\Http\Message\ServerRequestInterface, response: \Psr\Http\Message\ResponseInterface}
     */
    public function clearIdentity(ServerRequestInterface $request, ResponseInterface $response): array
    {
        $cookieName = $this->getConfig('cookie') ?? 'jwt_token';
        $extraCookies = (array)($this->getConfig('clearCookies') ?? []);
        $names = array_unique(array_merge([$cookieName], $extraCookies));

        $options = [
            'path' => $this->getConfig('cookiePath') ?? '/',
            'domain' => $this->getConfig('cookieDomain') ?? $this->getConfig('domain'),
            'secure' => $this->getConfig('cookieSecure') ?? true,
            'httponly' => $this->getConfig('cookieHttpOnly') ?? true,
            'samesite' => $this->getConfig('cookieSameSite') ?? 'Lax',
        ];

        foreach ($names as $name) {
            $cookie = Cookie::create($name, '', $options)->withExpired();
            $response = $response->withAddedHeader('Set-Cookie', $cookie->toHeaderValue());
        }

        return [
            'request' => $request,
            'response' => $response,
        ];
    }
}
