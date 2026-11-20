#ifndef EFIVAR_H
#define EFIVAR_H

#include "general.h"
#include "utils.h"

void SpoofEfiVariables(RNG_STATE *rng);
void InstallSecureBootHook(void);

#endif
