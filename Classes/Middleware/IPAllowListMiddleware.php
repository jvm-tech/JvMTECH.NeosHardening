<?php
namespace JvMTECH\NeosHardening\Middleware;

use Neos\Flow\Annotations as Flow;
use GuzzleHttp\Psr7\Response;
use Neos\Utility\Arrays;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\MiddlewareInterface;
use Psr\Http\Server\RequestHandlerInterface;

class IPAllowListMiddleware implements MiddlewareInterface
{
    /**
     * @Flow\InjectConfiguration()
     * @var array
     */
    protected array $settings;

    public function process(ServerRequestInterface $request, RequestHandlerInterface $handler): ResponseInterface
    {
        $allowedIPv4 = Arrays::getValueByPath($this->settings, 'allowedIPs.IPv4');
        $allowedIPv6 = Arrays::getValueByPath($this->settings, 'allowedIPs.IPv6');
        if ($allowedIPv4 === null || $allowedIPv6 === null || (count($allowedIPv4) <= 0 && count($allowedIPv6) <= 0)) {
            return $handler->handle($request);
        }

        // Match against the *decoded* request path, like Flow's router does. The raw REQUEST_URI
        // must not be used: Flow routes e.g. "/%6Eeos/login" to the backend, while a regex on the
        // raw value would not recognize it and skip the IP check. All leading slashes are stripped.
        $requestPath = ltrim(rawurldecode($request->getUri()->getPath()), '/');
        if ($requestPath === '') {
            return $handler->handle($request);
        }

        // Case-insensitive by default, so the check never depends on how strictly the router
        // treats letter case.
        $regex = '/^(' . preg_quote($this->settings['loginUri'] ?: 'neos', '/') . ')?($|\/)/i';
        if ($this->settings['loginUriRegex']) {
            $regex = $this->settings['loginUriRegex'];
        }
        if (preg_match($regex, $requestPath) !== 1) {
            return $handler->handle($request);
        }

        $remoteAddress = $this->getRemoteAddress($request);
        if ($remoteAddress === '') {
            return new Response(403);
        }

        if (in_array($remoteAddress, $allowedIPv4, true) || in_array($remoteAddress, $allowedIPv6, true)) {
            return $handler->handle($request);
        }

        if (filter_var($remoteAddress, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
            foreach ($allowedIPv4 as $allowedIP) {
                if ($this->ipv4_in_range($remoteAddress, (string)$allowedIP)) {
                    return $handler->handle($request);
                }
            }
        }

        if (filter_var($remoteAddress, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)) {
            foreach ($allowedIPv6 as $allowedIP) {
                if ($this->ipv6_in_range($remoteAddress, (string)$allowedIP)) {
                    return $handler->handle($request);
                }
            }
        }

        return new Response(403);
    }

    /**
     * Only server params the client cannot control may be used. By default this is REMOTE_ADDR,
     * which the web server sets from the TCP connection (or from a header that its own trusted
     * proxy overwrote). Request headers such as HTTP_X_REAL_IP or HTTP_X_FORWARDED_FOR must only
     * be configured if a trusted proxy in front always overwrites them – otherwise any client can
     * claim to come from an allowed IP.
     */
    protected function getRemoteAddress(ServerRequestInterface $request): string
    {
        $serverParams = $request->getServerParams();
        $serverParamsIpKeys = array_filter((array)Arrays::getValueByPath($this->settings, 'allowedIPs.serverParamsIpKeys'));
        ksort($serverParamsIpKeys);

        foreach ($serverParamsIpKeys as $serverParamsIpKey) {
            $value = trim((string)($serverParams[$serverParamsIpKey] ?? ''));
            if ($value !== '') {
                return $value;
            }
        }
        return '';
    }

    /**
     * https://raw.githubusercontent.com/cloudflarearchive/Cloudflare-Tools/master/cloudflare/ip_in_range.php->ipv4_in_range()
     *
     * @param $ip
     * @param $range
     * @return bool
     */
    protected function ipv4_in_range($ip, $range) : bool
    {
        if (strpos($range, '/') !== false) {
            // $range is in IP/NETMASK format
            list($range, $netmask) = explode('/', $range, 2);
            if (strpos($netmask, '.') !== false) {
                // $netmask is a 255.255.0.0 format
                $netmask = str_replace('*', '0', $netmask);
                $netmask_dec = ip2long($netmask);
                return ( (ip2long($ip) & $netmask_dec) == (ip2long($range) & $netmask_dec) );
            } else {
                // $netmask is a CIDR size block
                // fix the range argument
                $x = explode('.', $range);
                while(count($x)<4) $x[] = '0';
                list($a,$b,$c,$d) = $x;
                $range = sprintf("%u.%u.%u.%u", empty($a)?'0':$a, empty($b)?'0':$b,empty($c)?'0':$c,empty($d)?'0':$d);
                $range_dec = ip2long($range);
                $ip_dec = ip2long($ip);

                # Strategy 1 - Create the netmask with 'netmask' 1s and then fill it to 32 with 0s
                #$netmask_dec = bindec(str_pad('', $netmask, '1') . str_pad('', 32-$netmask, '0'));

                # Strategy 2 - Use math to create it
                $wildcard_dec = pow(2, (32-$netmask)) - 1;
                $netmask_dec = ~ $wildcard_dec;

                return (($ip_dec & $netmask_dec) == ($range_dec & $netmask_dec));
            }
        } else {
            // range might be 255.255.*.* or 1.2.3.0-1.2.3.255
            if (strpos($range, '*') !==false) { // a.b.*.* format
                // Just convert to A-B format by setting * to 0 for A and 255 for B
                $lower = str_replace('*', '0', $range);
                $upper = str_replace('*', '255', $range);
                $range = "$lower-$upper";
            }

            if (strpos($range, '-')!==false) { // A-B format
                list($lower, $upper) = explode('-', $range, 2);
                $lower_dec = (float)sprintf("%u",ip2long($lower));
                $upper_dec = (float)sprintf("%u",ip2long($upper));
                $ip_dec = (float)sprintf("%u",ip2long($ip));
                return ( ($ip_dec>=$lower_dec) && ($ip_dec<=$upper_dec) );
            }
            return false;
        }
    }

    /**
     * IPv6 match against a single address or a CIDR network (e.g. "2001:db8::/32").
     * Compares the binary representation, so different notations of the same address
     * ("2001:db8::1" vs. "2001:0db8:0000::0001") match as well.
     *
     * @param string $ip
     * @param string $range_ip
     * @return bool
     */
    protected function ipv6_in_range($ip, $range_ip) : bool
    {
        [$network, $prefix] = array_pad(explode('/', trim($range_ip), 2), 2, '128');
        $ipBinary = @inet_pton($ip);
        $networkBinary = @inet_pton($network);
        if ($ipBinary === false || $networkBinary === false || strlen($ipBinary) !== 16 || strlen($networkBinary) !== 16
            || !ctype_digit((string)$prefix) || (int)$prefix > 128
        ) {
            return false;
        }

        $prefix = (int)$prefix;
        $fullBytes = intdiv($prefix, 8);
        if (strncmp($ipBinary, $networkBinary, $fullBytes) !== 0) {
            return false;
        }
        $remainingBits = $prefix % 8;
        if ($remainingBits === 0) {
            return true;
        }
        $mask = (0xFF << (8 - $remainingBits)) & 0xFF;
        return (ord($ipBinary[$fullBytes]) & $mask) === (ord($networkBinary[$fullBytes]) & $mask);
    }

}
