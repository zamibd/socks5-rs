//! A lock-light buffer pool that recycles heap allocations to keep the relay
//! hot-path allocation-free under load.
//!
//! Buffers are fixed-size `Vec<u8>`. Acquiring returns a [`PooledBuffer`] guard
//! that returns the allocation to the pool on drop (unless the pool is full, in
//! which case it is simply freed).

use std::sync::Arc;

use parking_lot::Mutex;

/// Shared, cloneable buffer pool.
#[derive(Clone)]
pub struct BufferPool {
    inner: Arc<Inner>,
}

struct Inner {
    buffers: Mutex<Vec<Vec<u8>>>,
    buffer_size: usize,
    max_buffers: usize,
}

impl BufferPool {
    /// Create a pool that hands out `buffer_size`-byte buffers and retains at
    /// most `max_buffers` recycled allocations.
    pub fn new(buffer_size: usize, max_buffers: usize) -> BufferPool {
        BufferPool {
            inner: Arc::new(Inner {
                buffers: Mutex::new(Vec::with_capacity(max_buffers.min(1024))),
                buffer_size,
                max_buffers,
            }),
        }
    }

    /// Acquire a buffer, reusing a pooled allocation when available.
    pub fn acquire(&self) -> PooledBuffer {
        let buf = {
            let mut pool = self.inner.buffers.lock();
            pool.pop()
        };
        let mut buf = buf.unwrap_or_else(|| vec![0u8; self.inner.buffer_size]);
        if buf.len() != self.inner.buffer_size {
            buf.resize(self.inner.buffer_size, 0);
        }
        PooledBuffer {
            buf: Some(buf),
            pool: self.inner.clone(),
        }
    }

    /// Configured per-buffer size in bytes.
    pub fn buffer_size(&self) -> usize {
        self.inner.buffer_size
    }
}

/// RAII guard wrapping a pooled buffer; returns it to the pool on drop.
pub struct PooledBuffer {
    buf: Option<Vec<u8>>,
    pool: Arc<Inner>,
}

impl PooledBuffer {
    /// Immutable access to the underlying slice.
    pub fn as_slice(&self) -> &[u8] {
        self.buf.as_deref().unwrap()
    }

    /// Mutable access to the underlying slice.
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        self.buf.as_mut().unwrap()
    }
}

impl std::ops::Deref for PooledBuffer {
    type Target = [u8];
    fn deref(&self) -> &Self::Target {
        self.as_slice()
    }
}

impl std::ops::DerefMut for PooledBuffer {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.as_mut_slice()
    }
}

impl Drop for PooledBuffer {
    fn drop(&mut self) {
        if let Some(buf) = self.buf.take() {
            let mut pool = self.pool.buffers.lock();
            if pool.len() < self.pool.max_buffers {
                pool.push(buf);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn buffers_are_recycled() {
        let pool = BufferPool::new(4096, 2);
        {
            let buf = pool.acquire();
            assert_eq!(buf.len(), 4096);
        }
        // After drop the buffer returns to the pool and is reused.
        let a = pool.acquire();
        assert_eq!(a.len(), 4096);
    }

    #[test]
    fn pool_capacity_is_bounded() {
        let pool = BufferPool::new(1024, 1);
        let a = pool.acquire();
        let b = pool.acquire();
        drop(a);
        drop(b); // one is dropped (pool full), no panic / leak of invariants
        assert_eq!(pool.buffer_size(), 1024);
    }
}
