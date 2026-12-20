// This file Copyright © Mnemosyne LLC.
// It may be used under GPLv2 (SPDX: GPL-2.0-only), GPLv3 (SPDX: GPL-3.0-only),
// or any future license endorsed by Mnemosyne LLC.
// License text can be found in the licenses/ folder.

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstddef> // std::byte
#include <cstdint> // uint64_t, uint32_t
#include <cstdlib>
#include <deque>
#include <map>
#include <memory>
#include <mutex>
#include <ranges>
#include <thread>
#include <utility> // for std::move()
#include <vector>

#include "libtransmission/crypto-utils.h"
#include "libtransmission/env.h"
#include "libtransmission/file.h"
#include "libtransmission/types.h"
#include "libtransmission/verify.h"

using namespace std::chrono_literals;

namespace
{
[[nodiscard]] auto current_time_secs()
{
    return std::chrono::time_point_cast<std::chrono::seconds>(std::chrono::steady_clock::now());
}

[[nodiscard]] size_t verify_worker_count() noexcept
{
    if (auto const env = tr_env_get_string("TR_VERIFY_WORKERS"); !std::empty(env))
    {
        char* end = nullptr;
        auto const parsed = std::strtol(env.c_str(), &end, 10);
        if (end != env.c_str() && *end == '\0' && parsed >= 1L)
        {
            return std::clamp<size_t>(static_cast<size_t>(parsed), 1U, 16U);
        }
    }

    auto const hw = std::thread::hardware_concurrency();
    return hw == 0U ? 1U : std::clamp<size_t>(hw, 1U, 4U);
}

void maybe_sleep_during_verify(
    std::chrono::milliseconds const sleep_per_seconds_during_verify,
    std::chrono::time_point<std::chrono::steady_clock, std::chrono::seconds>& last_slept_at)
{
    if (sleep_per_seconds_during_verify > std::chrono::milliseconds::zero())
    {
        /* sleeping even just a few msec per second goes a long
         * way towards reducing IO load... */
        if (auto const now = current_time_secs(); last_slept_at != now)
        {
            last_slept_at = now;
            std::this_thread::sleep_for(sleep_per_seconds_during_verify);
        }
    }
}

void verify_torrent_sequential(
    tr_verify_worker::Mediator& verify_mediator,
    std::atomic<bool> const& abort_flag,
    std::chrono::milliseconds const sleep_per_seconds_during_verify)
{
    tr_sys_file_t fd = TR_BAD_SYS_FILE;
    uint64_t file_pos = 0U;
    uint32_t piece_pos = 0U;
    tr_file_index_t file_index = 0U;
    tr_file_index_t prev_file_index = ~file_index;
    tr_piece_index_t piece = 0U;
    auto buffer = std::vector<std::byte>(1024U * 256U);
    auto sha = tr_sha1{};
    auto last_slept_at = current_time_secs();

    auto const& metainfo = verify_mediator.metainfo();
    while (!abort_flag && piece < metainfo.piece_count())
    {
        auto const file_length = metainfo.file_size(file_index);

        /* if we're starting a new file... */
        if (file_pos == 0U && fd == TR_BAD_SYS_FILE && file_index != prev_file_index)
        {
            auto const found = verify_mediator.find_file(file_index);
            fd = !found ? TR_BAD_SYS_FILE : tr_sys_file_open(*found, TR_SYS_FILE_READ | TR_SYS_FILE_SEQUENTIAL, 0);
            prev_file_index = file_index;
        }

        /* figure out how much we can read this pass */
        uint64_t left_in_piece = metainfo.piece_size(piece) - piece_pos;
        uint64_t left_in_file = file_length - file_pos;
        uint64_t bytes_this_pass = std::min(left_in_file, left_in_piece);
        bytes_this_pass = std::min(bytes_this_pass, uint64_t(std::size(buffer)));

        /* read a bit */
        if (fd != TR_BAD_SYS_FILE)
        {
            auto num_read = uint64_t{};
            if (tr_sys_file_read_at(fd, std::data(buffer), bytes_this_pass, file_pos, &num_read) && num_read > 0U)
            {
                bytes_this_pass = num_read;
                sha.add(std::data(buffer), bytes_this_pass);
            }
        }

        /* move our offsets */
        left_in_piece -= bytes_this_pass;
        left_in_file -= bytes_this_pass;
        piece_pos += bytes_this_pass;
        file_pos += bytes_this_pass;

        /* if we're finishing a piece... */
        if (left_in_piece == 0U)
        {
            auto const has_piece = sha.finish() == metainfo.piece_hash(piece);
            verify_mediator.on_piece_checked(piece, has_piece);
            maybe_sleep_during_verify(sleep_per_seconds_during_verify, last_slept_at);

            sha.clear();
            ++piece;
            piece_pos = 0U;
        }

        /* if we're finishing a file... */
        if (left_in_file == 0U)
        {
            if (fd != TR_BAD_SYS_FILE)
            {
                tr_sys_file_close(fd);
                fd = TR_BAD_SYS_FILE;
            }

            ++file_index;
            file_pos = 0U;
        }
    }

    /* cleanup */
    if (fd != TR_BAD_SYS_FILE)
    {
        tr_sys_file_close(fd);
    }
}
} // namespace

void tr_verify_worker::verify_torrent(
    Mediator& verify_mediator,
    std::atomic<bool> const& abort_flag,
    std::chrono::milliseconds const sleep_per_seconds_during_verify)
{
    verify_mediator.on_verify_started();

    auto const& metainfo = verify_mediator.metainfo();
    auto const piece_count = metainfo.piece_count();
    auto const piece_size = uint64_t{ metainfo.piece_size() };
    auto const num_workers = verify_worker_count();

    static constexpr size_t TargetMemBytes = 32U * 1024U * 1024U;
    static constexpr size_t MaxMemBytes = 64U * 1024U * 1024U;
    static constexpr size_t ReadChunkSize = 256U * 1024U;

    auto max_in_flight = size_t{};
    if (piece_size > 0U)
    {
        max_in_flight = piece_size <= 8U * 1024U * 1024U ?
            std::clamp<size_t>(TargetMemBytes / piece_size, num_workers, num_workers * 2U) :
            std::min<size_t>(num_workers, MaxMemBytes / piece_size);
    }

    if (num_workers <= 1U || piece_count <= 1U || piece_size == 0U || max_in_flight <= 1U)
    {
        verify_torrent_sequential(verify_mediator, abort_flag, sleep_per_seconds_during_verify);
        verify_mediator.on_verify_done(abort_flag);
        return;
    }

    struct PieceJob
    {
        tr_piece_index_t piece = 0U;
        std::vector<std::byte> data;
    };

    auto mutex = std::mutex{};
    auto cv = std::condition_variable{};
    auto free_buffers = std::vector<std::vector<std::byte>>{};
    auto work_queue = std::deque<PieceJob>{};
    auto completed = std::map<tr_piece_index_t, bool>{};
    auto allocated_buffers = size_t{};
    auto reader_done = false;
    auto next_report_piece = tr_piece_index_t{ 0U };
    auto last_slept_at = current_time_secs();

    auto const drain_completed_in_order = [&]()
    {
        while (!abort_flag)
        {
            auto has_piece = false;
            auto piece_to_report = tr_piece_index_t{};
            {
                auto const lock = std::scoped_lock{ mutex };
                auto const iter = completed.find(next_report_piece);
                if (iter == std::end(completed))
                {
                    return;
                }
                piece_to_report = iter->first;
                has_piece = iter->second;
                completed.erase(iter);
                ++next_report_piece;
            }

            verify_mediator.on_piece_checked(piece_to_report, has_piece);
            maybe_sleep_during_verify(sleep_per_seconds_during_verify, last_slept_at);
        }
    };

    auto workers = std::vector<std::thread>{};
    auto const start_workers = [&]()
    {
        if (!std::empty(workers))
        {
            return;
        }

        workers.reserve(num_workers);
        for (size_t i = 0; i < num_workers; ++i)
        {
            workers.emplace_back(
                [&]()
                {
                    auto sha = tr_sha1{};
                    for (;;)
                    {
                        auto job = PieceJob{};
                        {
                            auto lock = std::unique_lock{ mutex };
                            while (!abort_flag.load() && std::empty(work_queue) && !reader_done)
                            {
                                cv.wait_for(lock, 10ms);
                            }
                            if (abort_flag.load() || std::empty(work_queue))
                            {
                                cv.notify_all();
                                return;
                            }
                            job = std::move(work_queue.front());
                            work_queue.pop_front();
                        }

                        sha.clear();
                        if (!std::empty(job.data))
                        {
                            sha.add(std::data(job.data), std::size(job.data));
                        }
                        auto const has_piece = sha.finish() == metainfo.piece_hash(job.piece);

                        {
                            auto const lock = std::scoped_lock{ mutex };
                            job.data.clear();
                            free_buffers.push_back(std::move(job.data));
                            completed.emplace(job.piece, has_piece);
                        }
                        cv.notify_all();
                    }
                });
        }
    };

    auto empty_sha = tr_sha1{};
    auto const empty_hash = empty_sha.finish();

    // Sequential reader feeds piece buffers to the SHA-1 workers and reports results in order.
    tr_sys_file_t fd = TR_BAD_SYS_FILE;
    uint64_t file_pos = 0U;
    tr_file_index_t file_index = 0U;
    tr_file_index_t prev_file_index = ~file_index;

    for (tr_piece_index_t piece = 0U; !abort_flag && piece < piece_count; ++piece)
    {
        auto piece_buf = std::vector<std::byte>{};
        auto has_pool_buf = false;
        auto const acquire_piece_buf = [&]()
        {
            if (has_pool_buf)
            {
                return true;
            }

            auto lock = std::unique_lock{ mutex };
            while (!abort_flag && std::empty(free_buffers) && allocated_buffers >= max_in_flight)
            {
                if (completed.contains(next_report_piece))
                {
                    lock.unlock();
                    drain_completed_in_order();
                    lock.lock();
                    continue;
                }
                cv.wait_for(lock, 10ms);
            }

            if (abort_flag)
            {
                return false;
            }

            if (!std::empty(free_buffers))
            {
                piece_buf = std::move(free_buffers.back());
                free_buffers.pop_back();
            }
            else
            {
                piece_buf.reserve(static_cast<size_t>(piece_size));
                ++allocated_buffers;
            }

            piece_buf.clear();
            has_pool_buf = true;
            return true;
        };

        auto left_in_piece = uint64_t{ metainfo.piece_size(piece) };
        while (!abort_flag && left_in_piece > 0U)
        {
            auto const file_length = metainfo.file_size(file_index);

            if (file_pos == 0U && fd == TR_BAD_SYS_FILE && file_index != prev_file_index)
            {
                auto const found = verify_mediator.find_file(file_index);
                fd = !found ? TR_BAD_SYS_FILE : tr_sys_file_open(*found, TR_SYS_FILE_READ | TR_SYS_FILE_SEQUENTIAL, 0);
                prev_file_index = file_index;
            }

            uint64_t left_in_file = file_length - file_pos;
            uint64_t bytes_this_pass = std::min({ left_in_file, left_in_piece, uint64_t{ ReadChunkSize } });

            if (fd != TR_BAD_SYS_FILE && bytes_this_pass > 0U)
            {
                if (!acquire_piece_buf())
                {
                    break;
                }

                auto const old_size = std::size(piece_buf);
                piece_buf.resize(old_size + static_cast<size_t>(bytes_this_pass));
                auto num_read = uint64_t{};
                if (tr_sys_file_read_at(fd, std::data(piece_buf) + old_size, bytes_this_pass, file_pos, &num_read) &&
                    num_read > 0U)
                {
                    bytes_this_pass = num_read;
                    piece_buf.resize(old_size + static_cast<size_t>(num_read));
                }
                else
                {
                    piece_buf.resize(old_size);
                }
            }

            left_in_piece -= bytes_this_pass;
            left_in_file -= bytes_this_pass;
            file_pos += bytes_this_pass;

            if (left_in_file == 0U)
            {
                if (fd != TR_BAD_SYS_FILE)
                {
                    tr_sys_file_close(fd);
                    fd = TR_BAD_SYS_FILE;
                }

                ++file_index;
                file_pos = 0U;
            }
        }

        if (abort_flag)
        {
            break;
        }

        if (std::empty(piece_buf))
        {
            if (has_pool_buf)
            {
                auto const lock = std::scoped_lock{ mutex };
                free_buffers.push_back(std::move(piece_buf));
            }

            auto const has_piece = empty_hash == metainfo.piece_hash(piece);
            if (next_report_piece == piece)
            {
                ++next_report_piece;
                verify_mediator.on_piece_checked(piece, has_piece);
                maybe_sleep_during_verify(sleep_per_seconds_during_verify, last_slept_at);
            }
            else
            {
                {
                    auto const lock = std::scoped_lock{ mutex };
                    completed.emplace(piece, has_piece);
                }
                drain_completed_in_order();
            }
            continue;
        }

        start_workers();
        {
            auto const lock = std::scoped_lock{ mutex };
            work_queue.push_back({ .piece = piece, .data = std::move(piece_buf) });
        }
        cv.notify_one();
        drain_completed_in_order();
    }

    if (fd != TR_BAD_SYS_FILE)
    {
        tr_sys_file_close(fd);
    }

    {
        auto const lock = std::scoped_lock{ mutex };
        reader_done = true;
    }
    cv.notify_all();

    for (auto& worker : workers)
    {
        if (worker.joinable())
        {
            worker.join();
        }
    }

    if (!abort_flag)
    {
        drain_completed_in_order();
    }

    verify_mediator.on_verify_done(abort_flag);
}

void tr_verify_worker::verify_thread_func()
{
    for (;;)
    {
        {
            auto const lock = std::scoped_lock{ verify_mutex_ };

            if (stop_current_)
            {
                stop_current_ = false;
                stop_current_cv_.notify_one();
            }

            if (std::empty(todo_))
            {
                current_node_.reset();
                verify_thread_id_.reset();
                return;
            }

            current_node_ = std::move(todo_.extract(std::begin(todo_)).value());
        }

        verify_torrent(*current_node_->mediator_, stop_current_, sleep_per_seconds_during_verify_);
    }
}

void tr_verify_worker::add(std::unique_ptr<Mediator> mediator, tr_priority_t priority)
{
    auto const lock = std::scoped_lock{ verify_mutex_ };

    mediator->on_verify_queued();
    todo_.emplace(std::move(mediator), priority);

    if (!verify_thread_id_)
    {
        auto thread = std::thread(&tr_verify_worker::verify_thread_func, this);
        verify_thread_id_ = thread.get_id();
        thread.detach();
    }
}

void tr_verify_worker::remove(tr_sha1_digest_t const& info_hash)
{
    auto lock = std::unique_lock(verify_mutex_);

    if (current_node_ && current_node_->matches(info_hash))
    {
        stop_current_ = true;
        stop_current_cv_.wait(lock, [this]() { return !stop_current_; });
    }
    else if (auto const iter = std::ranges::find_if(todo_, [&info_hash](auto const& node) { return node.matches(info_hash); });
             iter != std::ranges::end(todo_))
    {
        iter->mediator_->on_verify_done(true /*aborted*/);
        todo_.erase(iter);
    }
}

tr_verify_worker::~tr_verify_worker()
{
    {
        auto const lock = std::scoped_lock{ verify_mutex_ };
        stop_current_ = true;
        todo_.clear();
    }

    while (verify_thread_id_.has_value())
    {
        std::this_thread::sleep_for(20ms);
    }
}

void tr_verify_worker::set_sleep_per_seconds_during_verify(std::chrono::milliseconds const sleep_per_seconds_during_verify)
{
    sleep_per_seconds_during_verify_ = sleep_per_seconds_during_verify;
}

int tr_verify_worker::Node::compare(Node const& that) const noexcept
{
    // prefer higher-priority torrents
    if (priority_ != that.priority_)
    {
        return priority_ > that.priority_ ? -1 : 1;
    }

    // prefer smaller torrents, since they will verify faster
    auto const& metainfo = mediator_->metainfo();
    auto const& that_metainfo = that.mediator_->metainfo();
    if (metainfo.total_size() != that_metainfo.total_size())
    {
        return metainfo.total_size() < that_metainfo.total_size() ? -1 : 1;
    }

    // uniqueness check
    auto const& this_hash = metainfo.info_hash();
    auto const& that_hash = that_metainfo.info_hash();
    if (this_hash != that_hash)
    {
        return this_hash < that_hash ? -1 : 1;
    }

    return 0;
}
