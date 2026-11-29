//! The serial port: opened without becoming the controlling terminal,
//! locked against other openers (`TIOCEXCL`), set to raw 8N1 with no flow
//! control, and read with a short timeout so the UI never blocks on it.
//!
//! Nothing here writes on its own: bytes go out only through
//! [`Port::write_all`] and [`Port::send_break`], which the console calls for
//! keys the user typed (see `docs/console.md`).

use std::os::fd::OwnedFd;
use std::path::Path;

use rustix::fs::{Mode, OFlags};
use rustix::io::Errno;
use rustix::termios::{self, ControlModes, InputModes, OptionalActions, SpecialCodeIndex};

/// Baud rates accepted in config.
pub const BAUD_RATES: &[u32] = &[
    1200, 2400, 4800, 9600, 19200, 38400, 57600, 115_200, 230_400, 460_800, 921_600,
];

/// Why the port can't be used. Never includes data read from the port.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SerialError {
    /// Nothing at that path (adapter not plugged in).
    #[error("no serial device at {0}")]
    Missing(String),
    /// Permission denied (the user needs the `dialout` group).
    #[error("no permission to open {0} (add the user to the dialout group)")]
    Permission(String),
    /// Another program has the port open exclusively.
    #[error("{0} is in use by another program")]
    Busy(String),
    /// The path isn't a terminal device.
    #[error("{0} is not a serial device")]
    NotATerminal(String),
    /// The baud rate isn't in [`BAUD_RATES`].
    #[error("unsupported baud rate {0}")]
    BadBaud(u32),
    /// The device was unplugged.
    #[error("the serial device was disconnected")]
    Gone,
    /// Any other system error.
    #[error("serial port error: {0}")]
    Io(String),
}

fn io_err(e: Errno) -> SerialError {
    if e == Errno::IO || e == Errno::NXIO || e == Errno::NODEV {
        SerialError::Gone
    } else {
        SerialError::Io(e.to_string())
    }
}

/// An open, configured serial port.
#[derive(Debug)]
pub struct Port {
    fd: OwnedFd,
}

impl Port {
    /// Open `path` at `baud`, 8N1, raw, no flow control.
    ///
    /// # Errors
    /// Any [`SerialError`].
    pub fn open(path: &Path, baud: u32) -> Result<Self, SerialError> {
        let name = path.display().to_string();
        if !BAUD_RATES.contains(&baud) {
            return Err(SerialError::BadBaud(baud));
        }
        // NOCTTY: never become the controlling terminal (a hangup must not
        // kill pocketops). NONBLOCK: don't hang on modem-control lines while
        // opening; cleared once configured.
        let flags = OFlags::RDWR | OFlags::NOCTTY | OFlags::NONBLOCK | OFlags::CLOEXEC;
        let fd = rustix::fs::open(path, flags, Mode::empty()).map_err(|e| match e {
            Errno::NOENT | Errno::NXIO | Errno::NODEV => SerialError::Missing(name.clone()),
            Errno::ACCESS | Errno::PERM => SerialError::Permission(name.clone()),
            Errno::BUSY => SerialError::Busy(name.clone()),
            other => SerialError::Io(other.to_string()),
        })?;
        if !termios::isatty(&fd) {
            return Err(SerialError::NotATerminal(name));
        }
        termios::ioctl_tiocexcl(&fd).map_err(io_err)?;

        let mut t = termios::tcgetattr(&fd).map_err(io_err)?;
        t.make_raw();
        t.control_modes &= !(ControlModes::CSIZE | ControlModes::PARENB | ControlModes::CSTOPB);
        t.control_modes |= ControlModes::CS8 | ControlModes::CLOCAL | ControlModes::CREAD;
        #[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
        {
            t.control_modes &= !ControlModes::CRTSCTS;
        }
        t.input_modes &= !(InputModes::IXON | InputModes::IXOFF | InputModes::IXANY);
        // Return what has arrived, or after 100 ms with nothing.
        t.special_codes[SpecialCodeIndex::VMIN] = 0;
        t.special_codes[SpecialCodeIndex::VTIME] = 1;
        t.set_speed(baud).map_err(|_| SerialError::BadBaud(baud))?;
        termios::tcsetattr(&fd, OptionalActions::Now, &t).map_err(io_err)?;
        termios::tcflush(&fd, termios::QueueSelector::IOFlush).map_err(io_err)?;

        let fl = rustix::fs::fcntl_getfl(&fd).map_err(io_err)?;
        rustix::fs::fcntl_setfl(&fd, fl - OFlags::NONBLOCK).map_err(io_err)?;
        Ok(Self { fd })
    }

    /// A second handle on the same open port (a duplicated descriptor), so
    /// one thread can read while another writes. Settings and the exclusive
    /// lock are shared; the port closes when the last handle is dropped.
    ///
    /// # Errors
    /// [`SerialError::Io`] if the descriptor can't be duplicated.
    pub fn try_clone(&self) -> Result<Self, SerialError> {
        self.fd
            .try_clone()
            .map(|fd| Self { fd })
            .map_err(|e| SerialError::Io(e.to_string()))
    }

    /// Read what has arrived, waiting at most about 100 ms. `Ok(0)` means
    /// nothing arrived.
    ///
    /// # Errors
    /// [`SerialError::Gone`] when unplugged, otherwise [`SerialError::Io`].
    pub fn read(&self, buf: &mut [u8]) -> Result<usize, SerialError> {
        match rustix::io::read(&self.fd, buf) {
            Ok(n) => Ok(n),
            Err(Errno::INTR | Errno::AGAIN) => Ok(0),
            Err(e) => Err(io_err(e)),
        }
    }

    /// Send `bytes` (keys the user typed).
    ///
    /// # Errors
    /// [`SerialError::Gone`] when unplugged, otherwise [`SerialError::Io`].
    pub fn write_all(&self, mut bytes: &[u8]) -> Result<(), SerialError> {
        while !bytes.is_empty() {
            match rustix::io::write(&self.fd, bytes) {
                Ok(0) => return Err(SerialError::Gone),
                Ok(n) => bytes = &bytes[n..],
                Err(Errno::INTR | Errno::AGAIN) => {}
                Err(e) => return Err(io_err(e)),
            }
        }
        Ok(())
    }

    /// Send a serial BREAK (only after the user confirmed it: on Linux
    /// consoles it can start a magic `SysRq`, on network gear it can drop to
    /// a ROM monitor).
    ///
    /// # Errors
    /// [`SerialError::Gone`] when unplugged, otherwise [`SerialError::Io`].
    pub fn send_break(&self) -> Result<(), SerialError> {
        termios::tcsendbreak(&self.fd).map_err(io_err)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};
    use std::os::unix::ffi::OsStrExt;
    use std::path::PathBuf;

    /// A pseudo-terminal pair: the master plays the remote device.
    fn pty() -> (OwnedFd, PathBuf) {
        let master = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY).unwrap();
        grantpt(&master).unwrap();
        unlockpt(&master).unwrap();
        let name = ptsname(&master, Vec::new()).unwrap();
        let path = PathBuf::from(std::ffi::OsStr::from_bytes(name.as_bytes()));
        (master, path)
    }

    fn read_some(port: &Port) -> Vec<u8> {
        let mut out = Vec::new();
        let mut buf = [0u8; 64];
        for _ in 0..20 {
            let n = port.read(&mut buf).unwrap();
            out.extend_from_slice(&buf[..n]);
            if n == 0 && !out.is_empty() {
                break;
            }
        }
        out
    }

    #[test]
    fn raw_both_ways_and_nothing_sent_on_open() {
        let (master, path) = pty();
        let port = Port::open(&path, 115_200).unwrap();
        // Raw: CR, ^C and ^D arrive untouched (no line editing, no signals).
        rustix::io::write(&master, b"login: \r\x03\x04").unwrap();
        assert_eq!(read_some(&port), b"login: \r\x03\x04");

        // Opening sent nothing to the device.
        let fl = rustix::fs::fcntl_getfl(&master).unwrap();
        rustix::fs::fcntl_setfl(&master, fl | OFlags::NONBLOCK).unwrap();
        let mut buf = [0u8; 16];
        assert_eq!(rustix::io::read(&master, &mut buf), Err(Errno::AGAIN));

        port.write_all(b"root\r").unwrap();
        std::thread::sleep(std::time::Duration::from_millis(50));
        let n = rustix::io::read(&master, &mut buf).unwrap();
        assert_eq!(&buf[..n], b"root\r");
    }

    #[test]
    fn a_clone_reads_while_the_original_writes() {
        let (master, path) = pty();
        let port = Port::open(&path, 115_200).unwrap();
        let reader = port.try_clone().unwrap();
        rustix::io::write(&master, b"from device").unwrap();
        assert_eq!(read_some(&reader), b"from device");
        port.write_all(b"typed").unwrap();
        std::thread::sleep(std::time::Duration::from_millis(50));
        let mut buf = [0u8; 16];
        let n = rustix::io::read(&master, &mut buf).unwrap();
        assert_eq!(&buf[..n], b"typed");
    }

    #[test]
    fn a_quiet_line_returns_promptly() {
        let (_master, path) = pty();
        let port = Port::open(&path, 9600).unwrap();
        let t = std::time::Instant::now();
        assert_eq!(port.read(&mut [0u8; 8]).unwrap(), 0);
        assert!(t.elapsed() < std::time::Duration::from_secs(1));
    }

    #[test]
    fn refusals() {
        assert_eq!(
            Port::open(Path::new("/dev/ttyUSB-missing"), 115_200).unwrap_err(),
            SerialError::Missing("/dev/ttyUSB-missing".into())
        );
        let (_m, path) = pty();
        assert_eq!(
            Port::open(&path, 115_201).unwrap_err(),
            SerialError::BadBaud(115_201)
        );
        let not_tty = std::env::temp_dir().join(format!("pocketops-serial-{}", std::process::id()));
        std::fs::write(&not_tty, b"").unwrap();
        assert!(matches!(
            Port::open(&not_tty, 115_200),
            Err(SerialError::NotATerminal(_))
        ));
        let _ = std::fs::remove_file(not_tty);
    }

    // Linux enforces TIOCEXCL on every tty, pseudo-terminals included; the
    // macOS pty driver accepts the ioctl but doesn't enforce it.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn a_second_opener_is_locked_out() {
        let (_m, path) = pty();
        let _first = Port::open(&path, 115_200).unwrap();
        if rustix::process::geteuid().is_root() {
            return; // root ignores TIOCEXCL (CI containers)
        }
        // TIOCEXCL: a second non-root open gets EBUSY.
        assert!(matches!(
            Port::open(&path, 115_200),
            Err(SerialError::Busy(_))
        ));
    }
}
