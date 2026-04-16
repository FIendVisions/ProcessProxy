#pragma once

#include "common.h"

// Start packet interception threads (blocking until g_state.running == false)
void interceptor_start(GlobalState& g);

// Stop interception (call from another thread, e.g. signal handler)
void interceptor_stop();
