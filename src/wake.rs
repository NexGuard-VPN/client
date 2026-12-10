use std::sync::Arc;
use std::time::Instant;

#[cfg(unix)]
mod imp {
    use std::time::Duration;

    pub struct Pipe {
        read: i32,
        write: i32,
    }

    impl Pipe {
        pub fn open() -> std::io::Result<Self> {
            let mut fds = [0i32; 2];
            if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
                return Err(std::io::Error::last_os_error());
            }
            for fd in fds {
                unsafe {
                    let flags = libc::fcntl(fd, libc::F_GETFL);
                    libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
                    libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
                }
            }
            Ok(Self { read: fds[0], write: fds[1] })
        }

        pub fn signal(&self) {
            let byte = 1u8;
            unsafe { libc::write(self.write, &byte as *const u8 as *const libc::c_void, 1) };
        }

        pub fn drain(&self) {
            let mut sink = [0u8; 64];
            while unsafe { libc::read(self.read, sink.as_mut_ptr() as *mut libc::c_void, sink.len()) } > 0 {}
        }

        pub fn fd(&self) -> i32 {
            self.read
        }
    }

    impl Drop for Pipe {
        fn drop(&mut self) {
            unsafe {
                libc::close(self.read);
                libc::close(self.write);
            }
        }
    }

    pub fn wait_readable(fds: &[i32], timeout: Duration) {
        let mut polled: Vec<libc::pollfd> = fds
            .iter()
            .map(|&fd| libc::pollfd { fd, events: libc::POLLIN, revents: 0 })
            .collect();
        let millis = timeout.as_millis().min(i32::MAX as u128) as i32;
        unsafe { libc::poll(polled.as_mut_ptr(), polled.len() as libc::nfds_t, millis) };
    }
}

#[cfg(not(unix))]
mod imp {
    use std::time::Duration;

    pub struct Pipe;

    impl Pipe {
        pub fn open() -> std::io::Result<Self> {
            Ok(Self)
        }

        pub fn signal(&self) {}

        pub fn drain(&self) {}

        pub fn fd(&self) -> i32 {
            -1
        }
    }

    pub fn wait_readable(_fds: &[i32], timeout: Duration) {
        std::thread::sleep(timeout);
    }
}

/// Lets a thread that hands the packet loop work (a relayed frame, a resolver
/// answer, a new netmap) end the loop's wait at once instead of on its next tick.
#[derive(Clone)]
pub struct Waker {
    pipe: Option<Arc<imp::Pipe>>,
}

impl Waker {
    pub fn new() -> Self {
        Self { pipe: imp::Pipe::open().ok().map(Arc::new) }
    }

    pub fn wake(&self) {
        if let Some(pipe) = self.pipe.as_ref() {
            pipe.signal();
        }
    }

    fn fd(&self) -> Option<i32> {
        self.pipe.as_ref().map(|pipe| pipe.fd())
    }

    fn drain(&self) {
        if let Some(pipe) = self.pipe.as_ref() {
            pipe.drain();
        }
    }
}

impl Default for Waker {
    fn default() -> Self {
        Self::new()
    }
}

/// How an idle packet loop rests: blocked on its descriptors until one is
/// readable, the waker fires or the next deadline is due. Where readiness
/// cannot be waited on (no pollable descriptors or no waker), it falls back to
/// a short capped sleep so relayed traffic is never held for a whole tick.
pub struct Rest {
    fds: Vec<i32>,
    waker: Waker,
    fallback: crate::idle::IdleBackoff,
}

impl Rest {
    pub fn new(fds: &[Option<i32>], waker: Waker, fallback: crate::idle::IdleBackoff) -> Self {
        Self { fds: fds.iter().flatten().copied().collect(), waker, fallback }
    }

    pub fn event_driven(&self) -> bool {
        cfg!(unix) && self.waker.fd().is_some() && !self.fds.is_empty()
    }

    pub fn busy(&mut self) {
        self.fallback.reset();
    }

    pub fn until(&mut self, deadline: Instant) {
        let timeout = deadline.saturating_duration_since(Instant::now());
        if self.event_driven() {
            let mut fds = self.fds.clone();
            fds.extend(self.waker.fd());
            imp::wait_readable(&fds, timeout);
            self.waker.drain();
        } else {
            imp::wait_readable(&[], self.fallback.next().min(timeout));
        }
    }
}

pub fn next_deadline(deadlines: &[Instant]) -> Instant {
    deadlines.iter().copied().min().unwrap_or_else(Instant::now)
}
