<?php
namespace JvMTECH\NeosHardening\Middleware;

use GuzzleHttp\Psr7\Response;
use Neos\Flow\Annotations as Flow;
use Neos\Flow\Security\Authentication\AuthenticationManagerInterface;
use Neos\Flow\Security\Context as SecurityContext;
use Neos\Utility\Arrays;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\MiddlewareInterface;
use Psr\Http\Server\RequestHandlerInterface;

/**
 * Requires an authenticated backend user for every request to the Neos backend (except the
 * login/logout routes) *before* the request is dispatched to a controller.
 *
 * Flow maps controller arguments (which can import and publish uploaded resources or touch
 * entities via property mapping) before the method privilege of the action is evaluated.
 * Rejecting anonymous backend requests in a middleware means they never reach that stage.
 * Flow's regular policy checks still apply afterwards.
 */
class BackendAuthenticationMiddleware implements MiddlewareInterface
{
    /**
     * @Flow\Inject
     * @var AuthenticationManagerInterface
     */
    protected $authenticationManager;

    /**
     * @Flow\Inject
     * @var SecurityContext
     */
    protected $securityContext;

    /**
     * @Flow\InjectConfiguration()
     * @var array
     */
    protected $settings;

    public function process(ServerRequestInterface $request, RequestHandlerInterface $handler): ResponseInterface
    {
        if ((bool)Arrays::getValueByPath($this->settings, 'backendAuthentication.enabled') !== true) {
            return $handler->handle($request);
        }

        // Decoded and lowercased, like the IP allowlist: Flow routes e.g. "/%6Eeos/..." to the backend.
        $requestPath = strtolower(ltrim(rawurldecode($request->getUri()->getPath()), '/'));
        $backendPrefix = strtolower(trim((string)($this->settings['loginUri'] ?? '') ?: 'neos', '/'));

        if ($requestPath !== $backendPrefix && strpos($requestPath, $backendPrefix . '/') !== 0) {
            return $handler->handle($request);
        }

        $subPath = (string)substr($requestPath, strlen($backendPrefix) + 1);
        if ($requestPath !== $backendPrefix && preg_match($this->getPublicPathsRegex(), $subPath) === 1) {
            return $handler->handle($request);
        }

        if ($this->isBackendUserAuthenticated()) {
            return $handler->handle($request);
        }

        // Keep the normal editor experience for page loads (bookmark to /neos -> login form) …
        if (in_array($request->getMethod(), ['GET', 'HEAD'], true)) {
            return new Response(303, ['Location' => '/' . $backendPrefix . '/login']);
        }

        // … but never let anonymous non-GET requests reach a controller. 401 (not 403) because the
        // Neos UI treats 401 – or a redirect ending in "login" – as "session expired" and shows its
        // re-login dialog instead of an error.
        return new Response(401, ['Content-Type' => 'text/plain'], 'Authentication required');
    }

    /**
     * Paths below the backend prefix that must stay reachable without a session.
     * Default: login form/POST (incl. format), token login, logout.
     */
    protected function getPublicPathsRegex(): string
    {
        $regex = (string)Arrays::getValueByPath($this->settings, 'backendAuthentication.publicPathsRegex');
        return $regex !== '' ? $regex : '#^(login(\.[a-z]+)?|login/token/[^/]+|logout(\.[a-z]+)?)$#';
    }

    protected function isBackendUserAuthenticated(): bool
    {
        // Re-authenticates tokens from an existing session; false for anonymous requests.
        if ($this->authenticationManager->isAuthenticated() !== true) {
            return false;
        }
        $requiredRole = (string)Arrays::getValueByPath($this->settings, 'backendAuthentication.requiredRole');
        return $this->securityContext->hasRole($requiredRole !== '' ? $requiredRole : 'Neos.Neos:AbstractEditor');
    }
}
