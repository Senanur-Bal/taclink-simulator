<?php

declare(strict_types=1);

namespace TacLink;

use InvalidArgumentException;
use RuntimeException;

final class Protocol
{
    public const PRIORITIES = ['LOW', 'NORMAL', 'HIGH', 'CRITICAL'];
    public const STATUSES = ['DELIVERED', 'DROPPED', 'CORRUPTED', 'RETRIED'];

    private string $hmacSecret;

    public function __construct(string $hmacSecret = 'taclink-default-dev-key')
    {
        if ($hmacSecret === '') {
            throw new InvalidArgumentException('HMAC secret cannot be empty.');
        }

        $this->hmacSecret = $hmacSecret;
    }

    /**
     * @param array<string, mixed> $payload
     * @return array<string, mixed>
     */
    public function buildFrame(
        string $msgId,
        int $seqNo,
        string $senderId,
        string $priority,
        array $payload
    ): array {
        if ($seqNo < 0) {
            throw new InvalidArgumentException('Sequence number must be non-negative.');
        }

        if (!in_array($priority, self::PRIORITIES, true)) {
            throw new InvalidArgumentException("Invalid priority: {$priority}");
        }

        $frame = [
            'msg_id' => $msgId,
            'seq_no' => $seqNo,
            'sender_id' => $senderId,
            'priority' => $priority,
            'timestamp' => microtime(true),
            'payload' => $payload,
        ];

        $frame['hmac'] = $this->signFrame($frame);

        return $frame;
    }

    /**
     * @param array<string, mixed> $frame
     */
    public function signFrame(array $frame): string
    {
        $copy = $frame;
        unset($copy['hmac']);

        $encoded = json_encode($copy, JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR);

        return hash_hmac('sha256', $encoded, $this->hmacSecret);
    }

    /**
     * @param array<string, mixed> $frame
     */
    public function verifyFrame(array $frame): bool
    {
        if (!isset($frame['hmac']) || !is_string($frame['hmac'])) {
            return false;
        }

        $expected = $this->signFrame($frame);

        return hash_equals($expected, $frame['hmac']);
    }

    /**
     * @param array<string, mixed> $frame
     * @param array{
     *     packet_loss_rate: int,
     *     delay_ms: int,
     *     tamper_rate: int,
     *     max_retries: int
     * } $config
     * @return array{
     *     status: string,
     *     latency_ms: int,
     *     retry_count: int,
     *     hmac_valid: bool,
     *     alert_type: ?string,
     *     frame: array<string, mixed>
     * }
     */
    public function transmitFrame(array $frame, array $config): array
    {
        $lossRate = max(0, min(100, (int) ($config['packet_loss_rate'] ?? 0)));
        $tamperRate = max(0, min(100, (int) ($config['tamper_rate'] ?? 0)));
        $baseDelayMs = max(0, (int) ($config['delay_ms'] ?? 0));
        $maxRetries = max(0, (int) ($config['max_retries'] ?? 3));

        $attempts = 0;
        $currentFrame = $frame;
        $totalLatency = 0;

        while ($attempts <= $maxRetries) {
            $attempts++;
            $jitter = random_int(0, 15);
            $attemptLatency = $baseDelayMs + $jitter;
            $totalLatency += $attemptLatency;

            $dropped = random_int(1, 100) <= $lossRate;
            if ($dropped) {
                if ($attempts > $maxRetries) {
                    return [
                        'status' => 'DROPPED',
                        'latency_ms' => $totalLatency,
                        'retry_count' => $attempts - 1,
                        'hmac_valid' => $this->verifyFrame($currentFrame),
                        'alert_type' => 'MAX_RETRY_EXCEEDED',
                        'frame' => $currentFrame,
                    ];
                }
                continue;
            }

            $tampered = random_int(1, 100) <= $tamperRate;
            if ($tampered) {
                $currentFrame['payload']['_corrupted'] = true;
                return [
                    'status' => 'CORRUPTED',
                    'latency_ms' => $totalLatency,
                    'retry_count' => $attempts - 1,
                    'hmac_valid' => $this->verifyFrame($currentFrame),
                    'alert_type' => 'HMAC_MISMATCH',
                    'frame' => $currentFrame,
                ];
            }

            $status = ($attempts > 1) ? 'RETRIED' : 'DELIVERED';

            return [
                'status' => $status,
                'latency_ms' => $totalLatency,
                'retry_count' => $attempts - 1,
                'hmac_valid' => $this->verifyFrame($currentFrame),
                'alert_type' => null,
                'frame' => $currentFrame,
            ];
        }

        throw new RuntimeException('Unexpected transmission loop termination.');
    }
}