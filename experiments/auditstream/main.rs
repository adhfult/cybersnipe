use std::io::{self, BufWriter, Read, Write};
use std::process::ExitCode;

fn parse(line: &[u8]) -> Option<(u8, u64)> {
    if !(5..=255).contains(&line.len()) || !matches!(line[0], b'O' | b'E') || line[1] != b',' {
        return None;
    }
    let mut parts = line[2..].splitn(2, |&x| x == b',');
    let number = parts.next()?;
    let note = parts.next()?;
    if !(1..=6).contains(&number.len()) || note.is_empty() {
        return None;
    }
    let mut value = 0;
    for &digit in number {
        if !digit.is_ascii_digit() {
            return None;
        }
        value = 10 * value + (digit - b'0') as u64;
    }
    std::str::from_utf8(note).ok()?;
    Some((line[0], value))
}

fn main() -> io::Result<ExitCode> {
    let mut input = io::stdin().lock();
    let mut output = BufWriter::with_capacity(65536, io::stdout().lock());
    let mut buf = [0; 65536];
    let mut line = Vec::with_capacity(256);
    let (mut rows, mut rejected, mut failed, mut elapsed, mut changes) = (0u64, 0u64, 0u64, 0u64, 0u64);
    let mut previous = 0;
    let mut mode = 0;
    loop {
        let n = input.read(&mut buf)?;
        if n == 0 { break; }
        for &x in &buf[..n] {
            if mode == 0 {
                if !matches!(x, b'S' | b'R') { return Ok(ExitCode::from(2)); }
                mode = x;
            } else if x == b'\n' {
                match parse(&line) {
                    Some((kind, ms)) if mode == b'R' => {
                        writeln!(output, "{{\"status\":\"{}\",\"ms\":{}}}", kind as char, ms)?;
                    }
                    Some((kind, ms)) => {
                        rows += 1;
                        failed += (kind == b'E') as u64;
                        elapsed += ms;
                        changes += (previous != 0 && previous != kind) as u64;
                        previous = kind;
                    }
                    None => rejected += 1,
                }
                line.clear();
            } else if line.len() < 256 {
                line.push(x);
            }
        }
    }
    if mode == 0 { return Ok(ExitCode::from(2)); }
    if !line.is_empty() { rejected += 1; }
    if mode == b'S' {
        writeln!(output, "{rows},{rejected},{failed},{elapsed},{changes}")?;
    }
    output.flush()?;
    Ok(ExitCode::SUCCESS)
}

#[test]
fn strict_header() {
    assert_eq!(parse(b"O,000012,note"), Some((b'O', 12)));
    assert_eq!(parse(b"O,1234567,long"), None);
    assert_eq!(parse(b"E,9,\xff"), None);
}
