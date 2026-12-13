<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrPasskeysBe\Utility;

use function in_array;
use function is_array;
use function parse_url;
use function preg_match;
use function strtolower;

/**
 * Validates and normalises a WebAuthn origin (scheme://host[:port]).
 */
final class OriginNormalizer
{
    private const DEFAULT_PORTS = ['https' => 443, 'http' => 80];

    /**
     * Return the origin as scheme://host[:port] in lower case, without the
     * default port, or null when the value is not a bare origin.
     *
     * Accepted: https with any host, http only for localhost (development).
     * Refused: a path other than "/", a query, a fragment, user info, a wildcard.
     */
    public static function normalize(string $value): ?string
    {
        if ($value === '' || preg_match('/[\s*]/', $value) === 1) {
            return null;
        }

        $parts = parse_url($value);

        if (!is_array($parts) || !isset($parts['scheme'], $parts['host'])) {
            return null;
        }

        if (isset($parts['user']) || isset($parts['pass']) || isset($parts['query']) || isset($parts['fragment'])) {
            return null;
        }

        if (isset($parts['path']) && $parts['path'] !== '/') {
            return null;
        }

        $scheme = strtolower($parts['scheme']);
        $host   = strtolower($parts['host']);

        if ($scheme !== 'https' && ($scheme !== 'http' || !in_array($host, ['localhost', '127.0.0.1', '[::1]'], true))) {
            return null;
        }

        $port = $parts['port'] ?? null;

        if ($port === null || $port === self::DEFAULT_PORTS[$scheme]) {
            return $scheme . '://' . $host;
        }

        return $scheme . '://' . $host . ':' . $port;
    }
}
