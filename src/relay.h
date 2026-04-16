#pragma once

#include "common.h"

// Start local TCP relay server (blocking)
void relay_start(GlobalState& g);

// Stop relay server
void relay_stop();
