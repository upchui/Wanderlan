//! Interactive terminal UI.
//!
//! The UI talks to the daemon only through the Unix socket. The logic lives
//! in [`app`] without any I/O; this module owns the terminal, the connection
//! and the event loop: it turns terminal input, timer ticks, daemon answers
//! and daemon events into [`Msg`]s and executes the [`Effect`]s the app
//! returns.

mod app;
mod diff;
mod draft;
mod filter;
#[cfg(test)]
pub(crate) mod fixtures;
mod form;
pub(crate) mod format;
mod help;
mod history;
mod input;
mod lanes;
mod localtime;
mod log;
pub(crate) mod macs;
mod ports;
mod theme;
mod traffic;
mod ui;
mod uplinks;
mod wizard;

use std::collections::VecDeque;
use std::io::{self, Stdout};
use std::path::Path;
use std::time::Duration;

use anyhow::{Context as _, Result};
use crossterm::event::{
    DisableBracketedPaste, DisableMouseCapture, EnableBracketedPaste, EnableMouseCapture,
    Event as TermEvent, EventStream, MouseEventKind,
};
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use crossterm::{cursor, execute};
use futures_util::StreamExt as _;
use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;
use tokio::sync::mpsc;
use tokio::time::{Instant, MissedTickBehavior};
use wanderlan_core::api::{self, Request};

use crate::client::{Client, ClientError};
use app::{App, Effect, Msg, Reply};

/// Options of the TUI.
#[derive(Debug, Clone)]
pub struct TuiOptions {
    /// Enable mouse support. Off by default so that the terminal's own text
    /// selection keeps working.
    pub mouse: bool,
    /// The network of the box to show (`None`: the default network).
    pub network: Option<String>,
}

type Term = Terminal<CrosstermBackend<Stdout>>;

/// Runs the TUI until the user quits.
pub async fn run(socket: &Path, options: TuiOptions) -> Result<()> {
    let mut terminal = setup(options.mouse).context("cannot initialise the terminal")?;
    let result = event_loop(&mut terminal, socket, options.mouse, options.network).await;
    restore(options.mouse);
    result
}

/// Raw mode, alternate screen, optional mouse capture, and a panic hook
/// that restores the terminal before the panic message is printed.
fn setup(mouse: bool) -> io::Result<Term> {
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        restore(mouse);
        previous(info);
    }));
    enable_raw_mode()?;
    let terminal = (|| {
        let mut stdout = io::stdout();
        // A paste arrives as one event, not as keys (terminals without it
        // ignore the request).
        execute!(stdout, EnterAlternateScreen, EnableBracketedPaste)?;
        if mouse {
            execute!(stdout, EnableMouseCapture)?;
        }
        Terminal::new(CrosstermBackend::new(stdout))
    })();
    if terminal.is_err() {
        restore(mouse);
    }
    terminal
}

/// Undoes [`setup`]; errors are ignored because there is nothing left to do.
fn restore(mouse: bool) {
    let mut stdout = io::stdout();
    if mouse {
        let _ = execute!(stdout, DisableMouseCapture);
    }
    let _ = disable_raw_mode();
    let _ = execute!(
        stdout,
        DisableBracketedPaste,
        LeaveAlternateScreen,
        cursor::Show
    );
}

/// An open connection. The generation tells answers of an old connection
/// apart after a reconnect.
#[derive(Debug)]
struct Connection {
    client: Client,
    events: mpsc::UnboundedReceiver<api::Event>,
    generation: u64,
}

/// What woke the event loop.
enum Wake {
    Terminal(Option<io::Result<TermEvent>>),
    Answer(u64, Msg),
    /// Result of local work (independent of the connection).
    Local(Msg),
    DaemonEvent(Option<api::Event>),
    Tick,
}

async fn next_daemon_event(conn: &mut Option<Connection>) -> Option<api::Event> {
    match conn {
        Some(c) => c.events.recv().await,
        None => std::future::pending().await,
    }
}

/// Messages taken at most before the screen is drawn again, so that it
/// still changes and the keys are read while a flood of events comes.
const BATCH: usize = 256;

/// The next message that is ready without waiting, unless `taken`, the
/// messages since the screen was drawn, reached [`BATCH`]. The event loop
/// draws the screen once for all of them (a burst of events, the answers
/// after a reconnect) instead of once per message, which would leave it
/// behind the daemon.
fn ready(
    taken: &mut usize,
    answers: &mut mpsc::UnboundedReceiver<(u64, Msg)>,
    local: &mut mpsc::UnboundedReceiver<Msg>,
    events: Option<&mut mpsc::UnboundedReceiver<api::Event>>,
) -> Option<Wake> {
    use mpsc::error::TryRecvError;
    let wake = if *taken >= BATCH {
        None
    } else if let Ok((generation, msg)) = answers.try_recv() {
        Some(Wake::Answer(generation, msg))
    } else if let Ok(msg) = local.try_recv() {
        Some(Wake::Local(msg))
    } else {
        events.and_then(|events| match events.try_recv() {
            Ok(event) => Some(Wake::DaemonEvent(Some(event))),
            Err(TryRecvError::Disconnected) => Some(Wake::DaemonEvent(None)),
            Err(TryRecvError::Empty) => None,
        })
    };
    *taken = if wake.is_some() { *taken + 1 } else { 0 };
    wake
}

async fn event_loop(
    terminal: &mut Term,
    socket: &Path,
    mouse: bool,
    mut network: Option<String>,
) -> Result<()> {
    let mut app = App::new(socket.display().to_string(), mouse);
    app.log.zone = localtime::load();
    let (answers_tx, mut answers) = mpsc::unbounded_channel::<(u64, Msg)>();
    let (local_tx, mut local) = mpsc::unbounded_channel::<Msg>();
    let mut conn: Option<Connection> = None;
    let mut generation = 0u64;
    let mut input = EventStream::new();
    let second = Duration::from_secs(1);
    let mut tick = tokio::time::interval_at(Instant::now() + second, second);
    tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut effects: VecDeque<Effect> = app.start().into();
    // Whether the screen is behind the app, and the messages taken since
    // it was drawn.
    let mut redraw = true;
    let mut taken = 0;

    loop {
        while let Some(effect) = effects.pop_front() {
            match effect {
                Effect::Quit => return Ok(()),
                Effect::Disconnect => conn = None,
                Effect::Connect => {
                    generation += 1;
                    let msg = match Client::connect(socket).await {
                        Ok((client, events)) => {
                            conn = Some(Connection {
                                client: client.for_network(network.clone()),
                                events,
                                generation,
                            });
                            Msg::Connected
                        }
                        Err(e) => {
                            conn = None;
                            Msg::ConnectFailed(e)
                        }
                    };
                    effects.extend(app.update(msg));
                }
                Effect::SwitchNetwork(chosen) => {
                    network = chosen;
                    conn = None;
                    generation += 1;
                    app = App::new(socket.display().to_string(), mouse);
                    app.log.zone = localtime::load();
                    effects.extend(app.start());
                    redraw = true;
                }
                Effect::Diagnose => {
                    let tx = local_tx.clone();
                    tokio::task::spawn_blocking(move || {
                        let _ = tx.send(Msg::Diagnosis(crate::service::diagnose(6)));
                    });
                }
                Effect::Request(request) => {
                    if let Some(c) = &conn {
                        let client = c.client.clone();
                        let tx = answers_tx.clone();
                        let generation = c.generation;
                        // The daemon answers the requests of a connection one
                        // after the other: one that takes long (a speed test
                        // for half a minute) gets a connection of its own, so
                        // that status, confirm and rollback are not held up.
                        let own = long_running(&request).then(|| socket.to_path_buf());
                        let network = network.clone();
                        tokio::spawn(async move {
                            let result = match own {
                                Some(socket) => match Client::connect(&socket).await {
                                    Ok((client, _)) => {
                                        perform(&client.for_network(network), request.clone()).await
                                    }
                                    Err(e) => Err(e),
                                },
                                None => perform(&client, request.clone()).await,
                            };
                            let _ = tx.send((generation, Msg::Response { request, result }));
                        });
                    } else {
                        // Not connected: answered at once, so nothing waits
                        // for an answer that never comes.
                        let _ = local_tx.send(Msg::Response {
                            request,
                            result: Err(ClientError::Api(api::ApiError::new(
                                "not connected to the daemon",
                            ))),
                        });
                    }
                }
            }
        }

        let events = conn.as_mut().map(|c| &mut c.events);
        let wake = match ready(&mut taken, &mut answers, &mut local, events) {
            Some(wake) => wake,
            None => {
                if redraw {
                    terminal
                        .draw(|frame| ui::draw(frame, &app))
                        .context("cannot draw the screen")?;
                    redraw = false;
                }
                tokio::select! {
                    ev = input.next() => Wake::Terminal(ev),
                    Some((generation, msg)) = answers.recv() => Wake::Answer(generation, msg),
                    Some(msg) = local.recv() => Wake::Local(msg),
                    ev = next_daemon_event(&mut conn) => Wake::DaemonEvent(ev),
                    _ = tick.tick() => Wake::Tick,
                }
            }
        };
        let msg = match wake {
            Wake::Terminal(None) => return Ok(()),
            Wake::Terminal(Some(Err(e))) => {
                return Err(e).context("cannot read terminal input");
            }
            Wake::Terminal(Some(Ok(TermEvent::Key(key)))) => Msg::Key(key),
            Wake::Terminal(Some(Ok(TermEvent::Paste(text)))) => Msg::Paste(text),
            // Only clicks and the wheel do something: a moving mouse
            // neither updates nor redraws.
            Wake::Terminal(Some(Ok(TermEvent::Mouse(m))))
                if mouse
                    && matches!(
                        m.kind,
                        MouseEventKind::Down(_)
                            | MouseEventKind::ScrollUp
                            | MouseEventKind::ScrollDown
                    ) =>
            {
                Msg::Mouse(m)
            }
            Wake::Terminal(Some(Ok(TermEvent::Mouse(_)))) => continue,
            // Resize and other events only need a redraw.
            Wake::Terminal(Some(Ok(_))) => {
                redraw = true;
                continue;
            }
            Wake::Answer(g, msg) if conn.as_ref().is_some_and(|c| c.generation == g) => msg,
            Wake::Answer(..) => continue,
            Wake::Local(msg) => msg,
            Wake::DaemonEvent(Some(event)) => Msg::Event(event),
            Wake::DaemonEvent(None) => match conn.take() {
                Some(c) => Msg::Disconnected(c.client.why_closed().await),
                None => Msg::Disconnected(ClientError::Closed),
            },
            Wake::Tick => Msg::Tick,
        };
        // The keys act only where the screen shows the views.
        if let Ok(size) = terminal.size() {
            app.too_small = ui::too_small(size.width, size.height);
        }
        effects.extend(app.update(msg));
        redraw = true;
    }
}

/// True for a request the daemon answers only after a while (it measures
/// or waits for another site).
fn long_running(request: &Request) -> bool {
    match request {
        Request::Speedtest(_) | Request::Perf(_) | Request::Join(_) | Request::InvitesPublic => {
            true
        }
        Request::Tune(p) => !p.detach,
        _ => false,
    }
}

/// Sends a request and decodes the answer into the matching [`Reply`].
async fn perform(client: &Client, request: Request) -> Result<Reply, ClientError> {
    Ok(match request {
        r @ Request::Status => Reply::Status(Box::new(client.call(r).await?)),
        r @ Request::Subscribe => Reply::History(client.call(r).await?),
        r @ Request::GetConfig => Reply::Config(client.call(r).await?),
        r @ (Request::Apply(_) | Request::ApplyFiles(_)) => Reply::Applied(client.call(r).await?),
        r @ Request::Confirm => Reply::Confirmed(client.call(r).await?),
        r @ Request::Interfaces => Reply::Interfaces(client.call(r).await?),
        r @ Request::MacTable => Reply::Macs(client.call(r).await?),
        r @ Request::VlanTraffic(_) => Reply::VlanTraffic(client.call(r).await?),
        r @ Request::History(_) => Reply::Traffic(Box::new(client.call(r).await?)),
        r @ Request::Validate(_) => {
            let _: api::Validation = client.call(r).await?;
            Reply::Done
        }
        r @ Request::Invite(_) => Reply::Invitation(client.call(r).await?),
        r @ Request::Join(_) => Reply::Joined(client.call(r).await?),
        r @ Request::Reset => Reply::Reset(client.call(r).await?),
        r @ (Request::Invites | Request::InvitesPublic) => Reply::Invites(client.call(r).await?),
        r @ Request::Networks => Reply::Networks(client.call(r).await?),
        r @ Request::AddNetwork(_) => {
            let _: api::NetworkInfo = client.call(r).await?;
            Reply::Done
        }
        r @ Request::RemoveNetwork(_) => Reply::Reset(client.call(r).await?),
        // The terminal UI does not wait for the end (the status shows it).
        Request::Tune(p) if p.detach => {
            let _: api::Done = client.call(Request::Tune(p)).await?;
            Reply::Done
        }
        r @ Request::Tune(_) => Reply::Tuned(client.call(r).await?),
        r @ Request::Perf(_) => Reply::Perf(Box::new(client.call(r).await?)),
        r @ Request::Speedtest(_) => Reply::Speedtest(Box::new(client.call(r).await?)),
        r @ Request::UpnpClose(_) => Reply::UpnpClosed(client.call(r).await?),
        r @ Request::Changes => Reply::Changes(client.call(r).await?),
        r @ Request::ChangeDiff(_) => Reply::ChangeDiff(client.call(r).await?),
        r @ Request::RevisionText(_) => {
            let _: api::KeptRevision = client.call(r).await?;
            Reply::Done
        }
        // (Not asked by the terminal UI: `wanderlan backup`, `restore`,
        // `breakout --forget`.)
        r @ (Request::Backup | Request::Restore(_) | Request::BreakoutForget(_)) => {
            let _: serde_json::Value = client.call(r).await?;
            Reply::Done
        }
        r @ (Request::Rollback
        | Request::Unblock(_)
        | Request::ProbeNow
        | Request::RenewBoxInterface(_)
        | Request::DeleteInvite(_)) => {
            let _: api::Done = client.call(r).await?;
            Reply::Done
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(n: u64) -> api::Event {
        api::Event {
            time_ms: n,
            level: api::Level::Info,
            peer: None,
            message: format!("event {n}"),
        }
    }

    /// A burst of messages (the events of a busy network, the history
    /// after a reconnect) is taken without waiting and drawn once per
    /// batch, not once per message; answers come before events, and a
    /// closed connection is seen after its last event.
    #[test]
    fn a_burst_of_messages_is_drawn_once_per_batch() {
        let (answers_tx, mut answers) = mpsc::unbounded_channel();
        let (local_tx, mut local) = mpsc::unbounded_channel();
        let (events_tx, events) = mpsc::unbounded_channel();
        for n in 0..BATCH as u64 + 10 {
            events_tx.send(event(n)).unwrap();
        }
        drop(events_tx);
        answers_tx.send((7, Msg::Tick)).unwrap();
        local_tx.send(Msg::Tick).unwrap();
        let mut events = Some(events);
        let mut taken = 0;
        let mut batches = Vec::new();
        let mut batch = Vec::new();
        for _ in 0..BATCH * 3 {
            match ready(&mut taken, &mut answers, &mut local, events.as_mut()) {
                Some(wake) => {
                    // The event loop drops a closed connection.
                    if matches!(wake, Wake::DaemonEvent(None)) {
                        events = None;
                    }
                    batch.push(wake);
                }
                // Here the screen is drawn.
                None if batch.is_empty() => break,
                None => batches.push(std::mem::take(&mut batch)),
            }
        }
        let sizes: Vec<usize> = batches.iter().map(Vec::len).collect();
        assert_eq!(sizes, [BATCH, 13]);
        assert!(matches!(batches[0][0], Wake::Answer(7, Msg::Tick)));
        assert!(matches!(batches[0][1], Wake::Local(Msg::Tick)));
        assert!(matches!(&batches[0][2], Wake::DaemonEvent(Some(e)) if e.time_ms == 0));
        assert!(matches!(batches[1][12], Wake::DaemonEvent(None)));
    }
}
