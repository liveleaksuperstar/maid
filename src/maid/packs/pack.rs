// maid's Rust library pack driver (kbpack.py): touches much of std so its code is linked in.
// Built with the local rustc; only std's functions go into the knowledge base, not these.
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fmt::Write as _;
use std::io::{self, BufRead, Read, Write};
use std::sync::{mpsc, Arc, Mutex, RwLock};
use std::{env, fs, net, path, process, thread, time};

fn maidpack_work(args: &[String]) -> io::Result<u64> {
    let mut map: HashMap<String, usize> = HashMap::new();
    let mut tree: BTreeMap<u32, String> = BTreeMap::new();
    let mut set: HashSet<Vec<u8>> = HashSet::new();
    let mut q: VecDeque<i64> = VecDeque::new();
    for (i, a) in args.iter().enumerate() {
        *map.entry(a.to_lowercase()).or_default() += i;
        tree.insert(i as u32, a.replace('x', "y").trim().to_string());
        set.insert(a.as_bytes().to_vec());
        q.push_back(a.parse::<i64>().unwrap_or(-1));
        let _ = a.parse::<f64>().map(|f| f.sqrt());
    }
    let mut s = String::new();
    for (k, v) in &map { writeln!(s, "{k:>8} {v:#x} {:?}", tree.get(&(*v as u32))).unwrap(); }
    let p = path::Path::new(args.first().map(|x| x.as_str()).unwrap_or("."));
    let mut total = 0u64;
    if let Ok(rd) = fs::read_dir(p) {
        for e in rd.flatten() { total += e.metadata().map(|m| m.len()).unwrap_or(0); }
    }
    if let Ok(mut f) = fs::File::open(p.join("x")) { let mut v = Vec::new(); f.read_to_end(&mut v)?; total += v.len() as u64; }
    let _ = fs::write(env::temp_dir().join("maidpack-unused"), s.as_bytes()).and_then(|_| fs::remove_file(env::temp_dir().join("maidpack-unused")));
    let shared = Arc::new(Mutex::new(0u64));
    let rw = Arc::new(RwLock::new(Vec::<u8>::new()));
    let (tx, rx) = mpsc::channel::<u64>();
    let hs: Vec<_> = (0..2).map(|i| { let sh = shared.clone(); let rw = rw.clone(); let tx = tx.clone();
        thread::spawn(move || { *sh.lock().unwrap() += i; rw.write().unwrap().push(i as u8); tx.send(i).unwrap(); }) }).collect();
    for h in hs { h.join().unwrap(); }
    drop(tx);
    total += rx.iter().sum::<u64>();
    let t = time::Instant::now();
    let _ = net::TcpStream::connect_timeout(&"127.0.0.1:9".parse().unwrap(), time::Duration::from_millis(1));
    let stdin = io::stdin();
    for line in stdin.lock().lines().take(0) { total += line?.len() as u64; }
    let mut out = io::stdout().lock();
    writeln!(out, "{} {} {:?} {:.3}", total, q.len(), set.len(), t.elapsed().as_secs_f64())?;
    eprintln!("{:?}", env::var("HOME"));
    if args.len() > 100 { process::exit(3); }
    if args.len() > 200 { panic!("too many: {}", args.len()); }
    Ok(total)
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let mut v: Vec<String> = args.iter().map(|a| format!("{a}{}", a.len())).collect();
    v.sort();
    v.dedup();
    match maidpack_work(&v) { Ok(n) => println!("{n}"), Err(e) => eprintln!("{e}") }
}
