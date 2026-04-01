#pragma once

#include <string>

enum class Severity { LOW, MEDIUM, HIGH, CRITICAL };

enum class Action { ALLOW, BLOCK, WARN, NOTIFY };

// Result of evaluating one event (or an accumulated outcome); keep this header data-only.
struct Decision {
  Severity severity;
  Action action;
  std::string reason;
};
