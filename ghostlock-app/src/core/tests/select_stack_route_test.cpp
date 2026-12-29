#include "route/select_stack_route.h"

#include <array>
#include <cassert>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <fcntl.h>
#include <unistd.h>

#include <type_traits>
#include <utility>

using namespace ghostlock;


int32_t main(void) {
    ghostlock::race::PiRace race;
    assert(race.reset(0, 0, 1));
    ghostlock::memory::WriteRequest request{};
    ghostlock::profile::SelectStackLayout layout = {.waiter_shift = 16, .compact_waiter = 1};
    const profile::TargetProfile profile{};
    const std::array<int32_t, 3> no_stdio = {-1, -1, -1};

    ghostlock::route::select_stack::SelectStackRoute context(&race, &request, profile, layout, no_stdio);
    assert(context.race == &race && context.request == &request);
    assert(&context.profile == &profile);
    assert(context.layout.waiter_shift == 16 && context.layout.compact_waiter);
    assert(!context.sock.valid() && !context.sock_peer.valid());
    assert(!context.stdio_backup[0].valid());
    assert(context.poison_ready == 0 && context.poison_ret == 0);
    assert(context.block_ret == 0 && context.block_errno == 0);
    assert(context.status.code == ghostlock::route::ROUTE_RETRYABLE);

    /* Borrowed stdio backup is recorded as a borrowed handle. */
    {
        const std::array<int32_t, 3> backups = {100, 101, 102};
        ghostlock::route::select_stack::SelectStackRoute borrowed_stdio(&race, &request, profile, layout, backups);
        assert(borrowed_stdio.stdio_backup[0].get() == 100);
        assert(borrowed_stdio.stdio_backup[2].get() == 102);
    }

    /* Poison builders: the three lock-side iovecs map onto rt_waiter
     * +0x28..+0x50 (task/lock/prio/deadline); the eight tree-side iovecs map
     * onto rt_waiter-0x48..+0x38 with the page-internal erase trick. */
    {
        ghostlock::route::select_stack::PoisonIovecs p;
        ghostlock::route::select_stack::build_lock_poison_iovecs(p, 0x1234, 0xffffffdead0000ULL, 140);
        assert(p.entries[0].iov_base == nullptr);
        assert(p.entries[0].iov_len == 0x1234);
        assert(p.entries[1].iov_base == reinterpret_cast<void *>(0xffffffdead0000ULL));
        assert(p.entries[1].iov_len == 140);
        assert(p.entries[2].iov_base == nullptr);
        assert(p.entries[2].iov_len == 16);
        /* Field mapping guard: iov[1].iov_len's low word is the prio the walk
         * reads at waiter+0x40; the upper word is +0x44 padding (must stay 0). */
        assert((p.entries[1].iov_len >> 32) == 0);

        const uint64_t craft = 0xffffffd71b83b000ULL;
        ghostlock::route::select_stack::TreePoisonIovecs t;
        ghostlock::route::select_stack::build_tree_poison_iovecs(t, craft, 0x1234);
        for (size_t i = 0; i < 4; i++) {
            assert(t.entries[i].iov_base == nullptr && t.entries[i].iov_len == 0);
        }
        /* iov[4].iov_len = waiter+0x00 tree_entry.pc = craft+0x100. */
        assert(t.entries[4].iov_base == nullptr);
        assert(t.entries[4].iov_len == craft + 0x100);
        /* iov[5] = waiter+0x08 right = 0, waiter+0x10 left = craft+0x108. */
        assert(t.entries[5].iov_base == nullptr);
        assert(t.entries[5].iov_len == craft + 0x108);
        /* iov[6] = waiter+0x18 pi.pc = craft+0x100, +0x20 right = 0. */
        assert(t.entries[6].iov_base == reinterpret_cast<void *>(craft + 0x100));
        assert(t.entries[6].iov_len == 0);
        /* iov[7] = waiter+0x28 pi.left = 0, +0x30 task (recvmsg re-plants). */
        assert(t.entries[7].iov_base == nullptr);
        assert(t.entries[7].iov_len == 0x1234);
        /* The erase's STORE#1 target and parent reads must stay page-internal:
         * rb_left = craft+0x108 and pc = craft+0x100 with *(craft+0x110) = 0
         * (the W1 FOPS zone) keep the rb_erase inside the craft page. */
        assert((t.entries[4].iov_len & 0xfff) == 0x100);
        assert((t.entries[5].iov_len & 0xfff) == 0x108);
        assert(t.entries[6].iov_base == reinterpret_cast<void *>(craft + 0x100));
    }

    /* Move-only: no copy, socketpair transfers with the move. */
    static_assert(!std::is_copy_constructible_v<ghostlock::route::select_stack::SelectStackRoute>);
    static_assert(!std::is_copy_assignable_v<ghostlock::route::select_stack::SelectStackRoute>);
    static_assert(std::is_move_constructible_v<ghostlock::route::select_stack::SelectStackRoute>);
    {
        ghostlock::route::select_stack::SelectStackRoute source(&race, &request, profile, layout, no_stdio);
        int32_t fds[2];
        assert(socketpair(AF_UNIX, SOCK_DGRAM, 0, fds) == 0);
        source.sock.reset(fds[0]);
        source.sock_peer.reset(fds[1]);
        source.poison_ready = 1;
        source.poison_ret = -1;
        ghostlock::route::select_stack::SelectStackRoute moved(std::move(source));
        assert(moved.sock.get() == fds[0]);
        assert(!source.sock.valid());
        assert(moved.sock_peer.get() == fds[1]);
        assert(moved.poison_ready == 1 && moved.poison_ret == -1);
        moved.destroy();
        assert(!moved.sock.valid() && !moved.sock_peer.valid());
        assert(fcntl(fds[0], F_GETFD) == -1 && errno == EBADF);
        assert(fcntl(fds[1], F_GETFD) == -1 && errno == EBADF);
    }

    /* A stuck consumer retains the socketpair for process lifetime. */
    {
        ghostlock::route::select_stack::SelectStackRoute stuck(&race, &request, profile, layout, no_stdio);
        int32_t fds[2];
        assert(socketpair(AF_UNIX, SOCK_DGRAM, 0, fds) == 0);
        stuck.sock.reset(fds[0]);
        stuck.sock_peer.reset(fds[1]);
        stuck.block_errno = 9;
        stuck.consumer_stuck = 1;
        stuck.destroy();
        assert(stuck.status.code == ghostlock::route::ROUTE_DIRTY_FAILURE);
        assert(stuck.status.step == 34);
        assert(stuck.status.error_number == 9);
        assert(!stuck.sock.valid() && !stuck.sock_peer.valid());
        assert(fcntl(fds[0], F_GETFD) != -1);
        assert(fcntl(fds[1], F_GETFD) != -1);
        close(fds[0]);
        close(fds[1]);
    }

    /* stdio restore keeps borrowed descriptors open (dup2 back onto stdout). */
    {
        int32_t saved_stdout = dup(1);
        assert(saved_stdout >= 0);
        const std::array<int32_t, 3> backups = {-1, saved_stdout, -1};
        ghostlock::route::select_stack::SelectStackRoute restored(&race, &request, profile, layout, backups);
        restored.destroy();
        assert(fcntl(saved_stdout, F_GETFD) != -1);
        close(saved_stdout);
    }

    /* disarm is idempotent and marks the route disarmed. */
    context.disarm();
    context.disarm();
    assert(context.status.kernel_disarmed == 1);
    assert(race.consumer_go.load() == 0);

    /* destroy without resources is idempotent and reports a clean fallback. */
    context.destroy();
    context.destroy();
    assert(context.status.userspace_clean == 1);
    assert(context.status.code == ghostlock::route::ROUTE_FALLBACK_SAFE);

    /* fail() records step and errno for the caller's log. */
    assert(context.fail(59, 5) == -1);
    assert(context.status.step == 59);
    assert(context.status.error_number == 5);

    puts("select_stack_route_test: ok");
    return 0;
}