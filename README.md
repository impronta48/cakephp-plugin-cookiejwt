# CookieJwtAuth

Authenticator CakePHP che estende `Authentication.Jwt`: prova prima il
comportamento standard (header `Authorization`, query param, ecc.) e, se non
trova un token valido, prova a leggerlo da un cookie. Implementa
`PersistenceInterface` così che `$this->Authentication->logout()` invalidi
anche il cookie (e, opzionalmente, eventuali cookie collegati come il refresh
token).

## Installazione

Aggiungere il plugin alla cartella `plugins/` del progetto e registrare il
namespace nell'autoload PSR-4 del `composer.json` dell'applicazione:

```json
"autoload": {
    "psr-4": {
        "CookieJwtAuth\\": "plugins/CookieJwtAuth/src/"
    }
}
```

Poi, in `src/Application.php`:

```php
$this->addPlugin('CookieJwtAuth');
```

## Uso

```php
use CookieJwtAuth\Authenticator\CookieJwtAuthenticator;

$service->loadAuthenticator(CookieJwtAuthenticator::class, [
    'secretKey' => file_get_contents(CONFIG . 'jwt.pem'),
    'algorithm' => 'RS256',
    'returnPayload' => false,
    'cookie' => 'jwt_token',        // nome del cookie da cui leggere il token
    'clearCookies' => ['jwt_refresh_token', 'user'], // altri cookie da invalidare al logout
    'cookieDomain' => '.example.com',
    'cookiePath' => '/',
    'cookieSecure' => true,
    'cookieHttpOnly' => true,
    'cookieSameSite' => 'None',
]);
```

Al logout (`$this->Authentication->logout()`), i cookie configurati vengono
impostati come scaduti. `cookieDomain`, `cookiePath`, `cookieSecure`,
`cookieHttpOnly` e `cookieSameSite` devono combaciare con gli attributi usati
per creare i cookie al login, altrimenti il browser non li rimuove.
