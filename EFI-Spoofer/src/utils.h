#ifndef UTILS_H
#define UTILS_H

#include "general.h"

typedef struct {
    UINT64 state;
} RNG_STATE;

void RngInit(RNG_STATE *rng);
UINT32 RngNext(RNG_STATE *rng);
int RandomRange(RNG_STATE *rng, int lo, int hi);
void RandomAlphaNum(RNG_STATE *rng, char *buf, int len);
void RandomHexString(RNG_STATE *rng, char *buf, int len);
void RandomBytes(RNG_STATE *rng, UINT8 *buf, int len);
void RandomDigits(RNG_STATE *rng, char *buf, int len);
void RandomUpperHex(RNG_STATE *rng, char *buf, int len);

#endif
