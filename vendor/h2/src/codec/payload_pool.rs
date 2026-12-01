//! Small, reusable DATA allocations keep received frames from pinning the
//! HTTP/2 decoder's buffer. The idea comes from Tachyon Core v0.6.3
//! (`fb03c40`, `vendor/h2/src/codec/recycle.rs`). This version bounds the
//! cache by size class, releases quiet classes, and leaves large frames on
//! the shared read buffer.

use super::BUFFER_IDLE_TIMEOUT;
use bytes::{Bytes, BytesMut};
use std::mem;
use std::sync::Mutex;
use std::time::Duration;
use tokio::runtime::Handle;

const CAPACITIES: [usize; 7] = [
    512,
    4096,
    16 * 1024,
    32 * 1024,
    64 * 1024,
    128 * 1024,
    256 * 1024,
];
// The decoder can enqueue several DATA frames before another worker returns
// any of their payloads. Bound the total dormant storage across all workers.
const MAX_SPARES: [usize; CAPACITIES.len()] = [4, 8, 64, 8, 4, 2, 1];
static POOL: Pool = Pool::new(BUFFER_IDLE_TIMEOUT);

pub(super) fn detach(payload: BytesMut) -> Bytes {
    POOL.detach(payload)
}

struct Pool {
    state: Mutex<State>,
    interval: Duration,
}

struct State {
    classes: [SizeClass; CAPACITIES.len()],
    reaper_armed: bool,
}

struct SizeClass {
    buffers: Vec<Vec<u8>>,
    touched: bool,
}

impl Pool {
    const fn new(interval: Duration) -> Self {
        Self {
            state: Mutex::new(State {
                classes: [const {
                    SizeClass {
                        buffers: Vec::new(),
                        touched: false,
                    }
                }; CAPACITIES.len()],
                reaper_armed: false,
            }),
            interval,
        }
    }

    fn detach(&'static self, payload: BytesMut) -> Bytes {
        if payload.is_empty() {
            return Bytes::new();
        }
        let Some(class) = CAPACITIES
            .iter()
            .position(|&capacity| payload.len() <= capacity)
        else {
            return payload.freeze();
        };

        let mut storage = self
            .take(class)
            .unwrap_or_else(|| Vec::with_capacity(CAPACITIES[class]));
        storage.extend_from_slice(&payload);
        drop(payload);
        Bytes::from_owner(Payload {
            pool: self,
            class,
            storage,
        })
    }

    fn take(&self, class: usize) -> Option<Vec<u8>> {
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        let class = &mut state.classes[class];
        class.touched = true;
        class.buffers.pop()
    }

    fn give(&'static self, class: usize, storage: &mut Vec<u8>) {
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        if state.classes[class].buffers.len() >= MAX_SPARES[class] {
            return;
        }
        let runtime = if state.reaper_armed {
            None
        } else {
            // The last Bytes reference may be released outside Tokio. Only
            // cache it when a task can guarantee eventual reclamation.
            let Ok(runtime) = Handle::try_current() else {
                return;
            };
            state.reaper_armed = true;
            Some(runtime)
        };
        let class = &mut state.classes[class];
        class.touched = true;
        storage.clear();
        class.buffers.push(mem::take(storage));
        drop(state);

        if let Some(runtime) = runtime {
            // Construct the guard before spawning so it also runs if the
            // runtime cancels the task before its first poll.
            let reaper = Reaper {
                pool: self,
                owns_cache: true,
            };
            drop(runtime.spawn(reaper.run()));
        }
    }
}

struct Reaper {
    pool: &'static Pool,
    owns_cache: bool,
}

impl Reaper {
    async fn run(mut self) {
        loop {
            tokio::time::sleep(self.pool.interval).await;
            if !self.tick() {
                break;
            }
        }
    }

    fn tick(&mut self) -> bool {
        let mut state = self
            .pool
            .state
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        // A touch in the previous interval buys this class a full quiet
        // interval. Ticks are shared across classes and never check the clock
        // on the DATA path.
        let expired: [_; CAPACITIES.len()] = std::array::from_fn(|index| {
            let class = &mut state.classes[index];
            if mem::take(&mut class.touched) {
                Vec::new()
            } else {
                mem::take(&mut class.buffers)
            }
        });
        let has_spares = state.classes.iter().any(|class| !class.buffers.is_empty());
        if !has_spares {
            // Hand off ownership while holding the lock so dropping a normally
            // completed task cannot affect a newly started reaper.
            state.reaper_armed = false;
            self.owns_cache = false;
        }
        drop(state);
        drop(expired);
        has_spares
    }
}

impl Drop for Reaper {
    fn drop(&mut self) {
        if self.owns_cache {
            let mut state = self
                .pool
                .state
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            state.reaper_armed = false;
            let expired: [_; CAPACITIES.len()] = std::array::from_fn(|index| {
                let class = &mut state.classes[index];
                class.touched = false;
                mem::take(&mut class.buffers)
            });
            drop(state);
            drop(expired);
        }
    }
}

struct Payload {
    pool: &'static Pool,
    class: usize,
    storage: Vec<u8>,
}

impl AsRef<[u8]> for Payload {
    fn as_ref(&self) -> &[u8] {
        &self.storage
    }
}

impl Drop for Payload {
    fn drop(&mut self) {
        self.pool.give(self.class, &mut self.storage);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn payload_is_detached_and_storage_is_reused_after_the_last_reference() {
        static POOL: Pool = Pool::new(BUFFER_IDLE_TIMEOUT);
        let input = BytesMut::from(&[42; 8192][..]);
        let input_ptr = input.as_ptr();
        let payload = POOL.detach(input);
        let payload_ptr = payload.as_ptr();
        assert_ne!(payload_ptr, input_ptr);

        let remaining = payload.slice(1..);
        drop(payload);
        assert!(remaining.iter().all(|&byte| byte == 42));
        drop(remaining);

        let next = POOL.detach(BytesMut::from(&[13; 8192][..]));
        assert_eq!(next.as_ptr(), payload_ptr);
        assert!(next.iter().all(|&byte| byte == 13));
    }

    #[test]
    fn large_payload_keeps_its_original_storage() {
        let input = BytesMut::from(&vec![42; CAPACITIES[6] + 1][..]);
        let input_ptr = input.as_ptr();
        let payload = detach(input);
        assert_eq!(payload.as_ptr(), input_ptr);
    }

    #[tokio::test]
    async fn idle_spares_are_released_without_another_frame() {
        static POOL: Pool = Pool::new(Duration::from_millis(5));
        drop(POOL.detach(BytesMut::from(&[42; 8192][..])));
        let slot = 2;
        {
            let state = POOL.state.lock().unwrap();
            assert!(state.reaper_armed);
            assert_eq!(state.classes[slot].buffers[0].capacity(), 16 * 1024);
        }
        tokio::time::timeout(Duration::from_secs(2), async {
            while POOL.state.lock().unwrap().reaper_armed {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("inactive cache must release memory without another frame");
        assert!(POOL.state.lock().unwrap().classes[slot].buffers.is_empty());
    }

    #[test]
    fn quiet_classes_expire_while_another_class_is_reused() {
        static POOL: Pool = Pool::new(BUFFER_IDLE_TIMEOUT);
        let mut reaper = Reaper {
            pool: &POOL,
            owns_cache: true,
        };
        {
            let mut state = POOL.state.lock().unwrap();
            state.reaper_armed = true;
            for class in [0, 2] {
                state.classes[class]
                    .buffers
                    .push(Vec::with_capacity(CAPACITIES[class]));
                state.classes[class].touched = true;
            }
        }
        assert!(reaper.tick());
        let mut active = POOL.take(0).expect("first tick keeps recent spares");
        POOL.give(0, &mut active);
        assert!(reaper.tick());
        let state = POOL.state.lock().unwrap();
        assert_eq!(state.classes[0].buffers.len(), 1);
        assert!(state.classes[2].buffers.is_empty());
    }

    #[test]
    fn runtime_shutdown_releases_spares_and_allows_a_new_reaper() {
        static POOL: Pool = Pool::new(BUFFER_IDLE_TIMEOUT);
        for _ in 0..2 {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_time()
                .build()
                .unwrap();
            runtime.block_on(async {
                drop(POOL.detach(BytesMut::from(&[7; 64][..])));
                assert!(POOL.state.lock().unwrap().reaper_armed);
            });
            drop(runtime);
            let state = POOL.state.lock().unwrap();
            assert!(!state.reaper_armed);
            assert!(state.classes[0].buffers.is_empty());
        }
        drop(POOL.detach(BytesMut::from(&[13; 64][..])));
        assert!(POOL.state.lock().unwrap().classes[0].buffers.is_empty());
    }
}
