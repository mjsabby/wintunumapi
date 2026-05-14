// SPDX-License-Identifier: MIT
//
// Clean-room user-mode wintun session for C++20.
// Implements only the runtime (non-admin) protocol: TUN_IOCTL_REGISTER_RINGS
// (0xCA6CE5C0) plus ring-buffer producer/consumer access.
//
// The wintun driver itself is unaffiliated with this code; this file
// implements an interoperable client of its published shared-memory ABI.

#pragma once

#include <cstdint>
#include <cstddef>
#include <span>
#include <string_view>
#include <system_error>

#define WIN32_LEAN_AND_MEAN
#include <windows.h>

namespace wintun {

inline constexpr std::uint32_t min_ring_capacity  = 0x00020000;  // 128 KiB
inline constexpr std::uint32_t max_ring_capacity  = 0x04000000;  // 64 MiB
inline constexpr std::uint32_t max_ip_packet_size = 0x0000FFFF;

// Distinct status returned from the non-throwing send/recv methods.
enum class status : std::uint32_t {
    ok               = 0,
    empty            = ERROR_NO_MORE_ITEMS,
    full             = ERROR_BUFFER_OVERFLOW,
    eof              = ERROR_HANDLE_EOF,
    invalid_data     = ERROR_INVALID_DATA,
};

class session {
public:
    // Opens the wintun device at `device_path` and registers a fresh pair of
    // rings. Throws std::system_error on any failure (bad capacity, device
    // not found, IOCTL rejected, etc.).
    //
    // `capacity` must be a power of two in [min_ring_capacity, max_ring_capacity].
    static session open(std::wstring_view device_path, std::uint32_t capacity);

    ~session() noexcept;

    session(const session&)            = delete;
    session& operator=(const session&) = delete;
    session(session&& other) noexcept;
    session& operator=(session&& other) noexcept;

    // Reserve `size` bytes in the outgoing ring and return a writable span you
    // fill with the layer-3 packet. Follow up with send_packet(packet) when
    // done. Returns an empty span and sets `st` on failure.
    [[nodiscard]] std::span<std::byte>
    allocate_send_packet(std::uint32_t size, status& st) noexcept;

    // Commit a buffer previously returned by allocate_send_packet().
    // Thread-safe with respect to other allocate/send pairs (slots are
    // released to the driver in allocation order).
    void send_packet(std::span<std::byte> packet) noexcept;

    // Try to dequeue one incoming packet. Returns an empty span and sets `st`
    // when nothing is available (st == empty), the adapter is shutting down
    // (st == eof), or the ring is corrupt (st == invalid_data).
    [[nodiscard]] std::span<const std::byte>
    receive_packet(status& st) noexcept;

    // Release a buffer obtained from receive_packet(). Thread-safe.
    void release_receive_packet(std::span<const std::byte> packet) noexcept;

    // Auto-reset event the driver signals when the Send ring's Tail moves
    // (i.e. new incoming data is available). Wait on it after receive_packet
    // returns `status::empty`. The handle is owned by the session.
    [[nodiscard]] HANDLE read_wait_event() const noexcept;

private:
    struct impl;
    impl* _p = nullptr;

    explicit session(impl* p) noexcept : _p(p) {}
};

} // namespace wintun
