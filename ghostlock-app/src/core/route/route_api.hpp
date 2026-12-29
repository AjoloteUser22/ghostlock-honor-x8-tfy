#ifndef GHOSTLOCK_ROUTE_API_HPP
#define GHOSTLOCK_ROUTE_API_HPP

#include <cstdint>
#include "support/status.hpp"
#include <sys/select.h>

#include "memory/payload_builder.h"
#include "route/route_status.h"

namespace ghostlock::session {
    struct ExploitSession;
} // namespace ghostlock::session

namespace ghostlock::route {
    /* Design M: the fd_set word helpers are gone with the pselect spray; the
     * poison builder lives in route/select_stack_route.h (host-tested). */
    void reserve_standard_io(void);

    RouteStatus do_pselect_fake_lock_route(const ghostlock::memory::WriteRequest *request);

    RouteStatus do_tcp_fake_lock_route(const ghostlock::memory::WriteRequest *request);

    RouteStatus do_kernel5_fake_lock_route(const ghostlock::memory::WriteRequest *request);
} // namespace ghostlock::route

#endif
