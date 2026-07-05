<?php

declare(strict_types=1);

namespace CookieJwtAuth;

use Cake\Core\BasePlugin;
use Cake\Core\PluginApplicationInterface;

class Plugin extends BasePlugin
{
    protected $routesEnabled = false;
    protected $consoleEnabled = false;
    protected $middlewareEnabled = false;

    public function bootstrap(PluginApplicationInterface $app): void
    {
        parent::bootstrap($app);
    }
}
