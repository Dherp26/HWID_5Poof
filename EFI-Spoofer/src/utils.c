#include "utils.h"

void RngInit(RNG_STATE *rng)
{
    EFI_TIME t;
    EFI_TIME_CAPABILITIES cap;
    gRT->GetTime(&t, &cap);

    rng->state = (UINT64)t.Year * 31536000ULL
               + (UINT64)t.Month * 2592000ULL
               + (UINT64)t.Day * 86400ULL
               + (UINT64)t.Hour * 3600ULL
               + (UINT64)t.Minute * 60ULL
               + (UINT64)t.Second
               + (UINT64)t.Nanosecond;

    if (rng->state == 0)
        rng->state = 0xDEADBEEFCAFE1234ULL;
}

UINT32 RngNext(RNG_STATE *rng)
{
    rng->state ^= rng->state << 13;
    rng->state ^= rng->state >> 7;
    rng->state ^= rng->state << 17;
    return (UINT32)(rng->state & 0xFFFFFFFF);
}

int RandomRange(RNG_STATE *rng, int lo, int hi)
{
    if (lo >= hi)
        return lo;
    return lo + (int)(RngNext(rng) % (UINT32)(hi - lo + 1));
}

void RandomAlphaNum(RNG_STATE *rng, char *buf, int len)
{
    static const char charset[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    for (int i = 0; i < len; i++)
        buf[i] = charset[RngNext(rng) % (sizeof(charset) - 1)];
    buf[len] = '\0';
}

void RandomHexString(RNG_STATE *rng, char *buf, int len)
{
    static const char hex[] = "0123456789ABCDEF";
    for (int i = 0; i < len; i++)
        buf[i] = hex[RngNext(rng) % 16];
    buf[len] = '\0';
}

void RandomBytes(RNG_STATE *rng, UINT8 *buf, int len)
{
    for (int i = 0; i < len; i++)
        buf[i] = (UINT8)(RngNext(rng) & 0xFF);
}

void RandomDigits(RNG_STATE *rng, char *buf, int len)
{
    for (int i = 0; i < len; i++)
        buf[i] = '0' + (RngNext(rng) % 10);
    buf[len] = '\0';
}

void RandomUpperHex(RNG_STATE *rng, char *buf, int len)
{
    static const char hex[] = "0123456789ABCDEF";
    for (int i = 0; i < len; i++)
        buf[i] = hex[RngNext(rng) % 16];
    buf[len] = '\0';
}
