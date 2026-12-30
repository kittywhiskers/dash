// Copyright (c) 2022 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <kernel/checks.h>

#include <random.h>
#include <util/translation.h>

#include <dashpay/pkc/bls24/context.hpp>

#include <memory>

namespace kernel {

std::optional<bilingual_str> SanityChecks(const Context&)
{
    if (!Random_SanityCheck()) {
        return Untranslated("OS cryptographic RNG sanity check failure. Aborting.");
    }

    // Also opens the context, without which operations on BLS24-509 abort
    if (!dashpay::pkc::Bls24Context::init()) {
        return Untranslated("BLS24-509 sanity check failure. Aborting.");
    }

    return std::nullopt;
}

}
