namespace SqlTunnel.Core.Policy;

using System.Net;
using SqlTunnel.Core.Abstractions;
using SqlTunnel.Core.Contracts;

/// <summary>
/// Bounded LRU token-bucket rate limiter per normalized source IP address.
/// </summary>
public sealed class SourceRateLimiter
{
    public const int DefaultMaxBuckets = 1024;
    public const double DefaultRefillRatePerSecond = 10.0;
    public const double DefaultBurstCapacity = 20.0;

    private readonly IClock _clock;
    private readonly int _maxBuckets;
    private readonly double _refillRatePerSecond;
    private readonly double _burstCapacity;
    private readonly Lock _sync = new();
    private readonly Dictionary<IPAddress, LinkedListNode<BucketEntry>> _buckets;
    private readonly LinkedList<BucketEntry> _lruList = new();

    public SourceRateLimiter(
        IClock? clock = null,
        int maxBuckets = DefaultMaxBuckets,
        double refillRatePerSecond = DefaultRefillRatePerSecond,
        double burstCapacity = DefaultBurstCapacity)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(maxBuckets, 1);
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(refillRatePerSecond, 0.0);
        ArgumentOutOfRangeException.ThrowIfLessThan(burstCapacity, 1.0);

        _clock = clock ?? SystemClock.Instance;
        _maxBuckets = maxBuckets;
        _refillRatePerSecond = refillRatePerSecond;
        _burstCapacity = burstCapacity;
        _buckets = new Dictionary<IPAddress, LinkedListNode<BucketEntry>>(Math.Min(maxBuckets, 256));
    }

    public int MaxBuckets => _maxBuckets;

    public int CurrentBucketCount
    {
        get
        {
            lock (_sync)
            {
                return _buckets.Count;
            }
        }
    }

    public bool TryAcquire(IPAddress sourceAddress)
    {
        ArgumentNullException.ThrowIfNull(sourceAddress);

        IPAddress key = IpCidr.NormalizeAddress(sourceAddress);
        long nowTimestamp = _clock.GetTimestamp();

        lock (_sync)
        {
            if (_buckets.TryGetValue(key, out LinkedListNode<BucketEntry>? node))
            {
                _lruList.Remove(node);
                _lruList.AddFirst(node);

                BucketEntry entry = node.Value;
                TimeSpan elapsed = _clock.GetElapsedTime(entry.LastTimestamp);
                double elapsedSeconds = Math.Max(0.0, elapsed.TotalSeconds);
                double replenished = Math.Min(_burstCapacity, entry.Tokens + (elapsedSeconds * _refillRatePerSecond));
                entry.LastTimestamp = nowTimestamp;

                if (replenished < 1.0)
                {
                    entry.Tokens = replenished;
                    return false;
                }

                entry.Tokens = replenished - 1.0;
                return true;
            }

            if (_buckets.Count >= _maxBuckets && _lruList.Last is LinkedListNode<BucketEntry> lruNode)
            {
                _lruList.RemoveLast();
                _buckets.Remove(lruNode.Value.Address);
            }

            var created = new BucketEntry(key, _burstCapacity - 1.0, nowTimestamp);
            var createdNode = new LinkedListNode<BucketEntry>(created);
            _lruList.AddFirst(createdNode);
            _buckets.Add(key, createdNode);
            return true;
        }
    }

    public void Clear()
    {
        lock (_sync)
        {
            _buckets.Clear();
            _lruList.Clear();
        }
    }

    private sealed class BucketEntry(IPAddress address, double tokens, long lastTimestamp)
    {
        public IPAddress Address { get; } = address;

        public double Tokens { get; set; } = tokens;

        public long LastTimestamp { get; set; } = lastTimestamp;
    }
}
