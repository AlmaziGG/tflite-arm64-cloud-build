use micro_wakeword::{Detector, Runtime};
use std::{env, fs};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = env::args().collect();
    let mut detector = Detector::from_config_with_runtime(&args[1], Runtime::from_path(&args[2]))?;
    for (session, path) in args[3..].iter().enumerate() {
        if session > 0 { detector.reset()?; }
        let pcm = fs::read(path)?;
        assert_eq!(pcm.len() % 2, 0);
        for (index, block) in pcm.chunks_exact(320).enumerate() {
            let samples: Vec<_> = block.chunks_exact(2)
                .map(|x| i16::from_le_bytes([x[0], x[1]])).collect();
            if let Some(event) = detector.process_audio(&samples)? {
                println!("hit {session} {} {}", (index + 1)*160, event.probability);
            }
        }
        println!("end {session} {} {}", pcm.len()/2, pcm.len()/320);
    }
    Ok(())
}
