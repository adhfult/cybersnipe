use std::io::{self, Read};

fn main() -> io::Result<()> {
    let mut input = io::stdin().lock();
    let mut buf = [0u8; 65536];
    let mut total: u64 = 0;
    loop {
        let n = input.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total += buf[..n].iter().filter(|&&byte| byte == b'\n').count() as u64;
    }
    println!("{}", total);
    Ok(())
}
