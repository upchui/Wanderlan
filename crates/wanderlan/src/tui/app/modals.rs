//! Keys of the windows on top of the view.

use crossterm::event::{KeyCode, KeyEvent};
use wanderlan_core::api::{InviteParams, Request, UnblockParams};
use wanderlan_core::identity::SiteId;

use super::*;
use crate::tui::draft::Draft;
use crate::tui::form::Form;
use crate::tui::traffic;

impl App {
    /// Opens the form for a new invitation.
    pub(super) fn invite(&mut self) {
        if !self.is_connected() {
            self.say(MessageKind::Error, "Not connected to the daemon.");
            return;
        }
        if self.refuse_while_busy() {
            return;
        }
        // A form that was refused (or cut off) comes back as it was.
        if let Some(form) = self.invite_pending.take() {
            self.modal = Some(Modal::Form(form));
            return;
        }
        // The rules are checked against what runs (not the draft): that is
        // what the new site joins.
        match self.running.as_ref().and_then(Draft::from_running) {
            Some(running) => self.modal = Some(Modal::Form(Form::invite(&running))),
            None => self.not_configured(),
        }
    }

    /// Opens the list of open invitations.
    pub(super) fn show_invites(&mut self, fx: &mut Vec<Effect>) {
        if !self.is_connected() {
            self.say(MessageKind::Error, "Not connected to the daemon.");
            return;
        }
        self.modal = Some(Modal::Invites { selected: 0 });
        fx.push(Effect::Request(Request::Invites));
    }

    pub(super) fn on_modal_key(
        &mut self,
        modal: Modal,
        key: &KeyEvent,
        fx: &mut Vec<Effect>,
    ) -> Option<Modal> {
        match modal {
            Modal::Help { scroll } => {
                let scroll = match key.code {
                    KeyCode::Esc | KeyCode::Enter | KeyCode::Char('q' | '?') => return None,
                    KeyCode::Up | KeyCode::Char('k') => scroll.saturating_sub(1),
                    KeyCode::Down | KeyCode::Char('j') => scroll.saturating_add(1),
                    KeyCode::PageUp => scroll.saturating_sub(10),
                    KeyCode::PageDown => scroll.saturating_add(10),
                    KeyCode::Home => 0,
                    KeyCode::End => u16::MAX,
                    _ => scroll,
                };
                // Known once the help was drawn at the current size.
                let max = match self.scrolls.help_max.get() {
                    0 => crate::tui::help::max_scroll(),
                    m => m,
                };
                Some(Modal::Help {
                    scroll: scroll.min(max),
                })
            }
            Modal::Ask(ask) => {
                let yes = match key.code {
                    KeyCode::Char('y' | 'Y') => true,
                    KeyCode::Enter => ask.action.enter_means_yes(),
                    KeyCode::Char('n' | 'N') | KeyCode::Esc => false,
                    _ => return Some(Modal::Ask(ask)),
                };
                match (yes, ask.action) {
                    // No: back where the question came from.
                    (false, AskAction::DiscardInput(form)) => Some(Modal::Form(*form)),
                    (false, AskAction::DiscardPorts(picker)) => Some(Modal::Ports(*picker)),
                    (false, AskAction::DeleteBoxInterface(at)) => {
                        Some(Modal::BoxInterfaces { at: Some(at) })
                    }
                    (true, AskAction::DeleteBoxInterface(at)) => {
                        self.remove_box_interface(at, fx);
                        Some(Modal::BoxInterfaces { at: None })
                    }
                    (false, AskAction::DeleteInvite { selected, .. }) => {
                        Some(Modal::Invites { selected })
                    }
                    (
                        false,
                        AskAction::ClosePorts {
                            router, selected, ..
                        },
                    ) => Some(Modal::UpnpPorts { router, selected }),
                    (
                        true,
                        AskAction::ClosePorts {
                            router,
                            port,
                            device,
                            selected,
                        },
                    ) => {
                        fx.push(Effect::Request(Request::UpnpClose(
                            wanderlan_core::api::UpnpCloseParams {
                                router: router.clone(),
                                port,
                                device,
                            },
                        )));
                        Some(Modal::UpnpPorts { router, selected })
                    }
                    (false, _) => None,
                    (true, AskAction::DeleteInvite { code, selected }) => {
                        fx.push(Effect::Request(Request::DeleteInvite(InviteParams {
                            code,
                        })));
                        Some(Modal::Invites { selected })
                    }
                    (true, action) => {
                        self.on_answer(action, fx);
                        None
                    }
                }
            }
            Modal::Form(form) => self.on_form_key(form, key, fx),
            Modal::Invites { selected } => self.on_invites_key(selected, key),
            Modal::UpnpPorts { router, selected } => self.on_upnp_ports_key(router, selected, key),
            Modal::BoxInterfaces { at } => self.on_box_interfaces_key(at, key, fx),
            Modal::Networks { selected } => self.on_networks_key(selected, key, fx),
            Modal::Measurement { scroll } => {
                // The wrapped lines, as drawn last.
                let max = self.scrolls.measure_max.get();
                let scroll = match key.code {
                    KeyCode::Esc | KeyCode::Enter | KeyCode::Char('q') => return None,
                    KeyCode::Up | KeyCode::Char('k') => scroll.saturating_sub(1),
                    KeyCode::Down | KeyCode::Char('j') => scroll.saturating_add(1).min(max),
                    KeyCode::PageUp => scroll.saturating_sub(10),
                    KeyCode::PageDown => scroll.saturating_add(10).min(max),
                    _ => scroll,
                };
                Some(Modal::Measurement { scroll })
            }
            Modal::Change {
                revision,
                lines,
                scroll,
            } => {
                let max = lines.as_ref().map_or(0, |l| {
                    u16::try_from(l.len().saturating_sub(1)).unwrap_or(u16::MAX)
                });
                let scroll = match key.code {
                    KeyCode::Esc | KeyCode::Enter | KeyCode::Char('q') => return None,
                    KeyCode::Up | KeyCode::Char('k') => scroll.saturating_sub(1),
                    KeyCode::Down | KeyCode::Char('j') => scroll.saturating_add(1),
                    KeyCode::PageUp => scroll.saturating_sub(10),
                    KeyCode::PageDown => scroll.saturating_add(10),
                    KeyCode::Home => 0,
                    KeyCode::End => max,
                    _ => scroll,
                }
                .min(max);
                Some(Modal::Change {
                    revision,
                    lines,
                    scroll,
                })
            }
            Modal::Messages { scroll } => match key.code {
                KeyCode::Esc | KeyCode::Enter | KeyCode::Char('q' | 'M') => None,
                KeyCode::Up | KeyCode::Char('k') => Some(Modal::Messages {
                    scroll: scroll.saturating_sub(1),
                }),
                KeyCode::Down | KeyCode::Char('j') => Some(Modal::Messages {
                    scroll: scroll.saturating_add(1).min(
                        u16::try_from(self.messages.len().saturating_sub(1)).unwrap_or(u16::MAX),
                    ),
                }),
                _ => Some(Modal::Messages { scroll }),
            },
            Modal::Firewall { scroll } => {
                // The wrapped lines, as drawn last.
                let max = self.scrolls.firewall_max.get();
                let scroll = match key.code {
                    KeyCode::Esc | KeyCode::Enter | KeyCode::Char('q' | 'F') => return None,
                    KeyCode::Up | KeyCode::Char('k') => scroll.saturating_sub(1),
                    KeyCode::Down | KeyCode::Char('j') => scroll.saturating_add(1),
                    KeyCode::PageUp => scroll.saturating_sub(10),
                    KeyCode::PageDown => scroll.saturating_add(10),
                    KeyCode::Home => 0,
                    KeyCode::End => max,
                    _ => scroll,
                }
                .min(max);
                Some(Modal::Firewall { scroll })
            }
            Modal::Peer { name, vlan, scroll } => self.on_peer_key(name, vlan, scroll, key, fx),
            Modal::Vlan { vid, back } => self.on_vlan_key(vid, back, key, fx),
            Modal::Site { name, scroll } => self.on_site_key(name, scroll, key),
            Modal::Review(review) => self.on_review_key(review, key, fx),
            Modal::Ports(picker) => self.on_ports_key(picker, key, fx),
            Modal::Uplinks(picker) => self.on_uplinks_key(picker, key),
        }
    }

    /// Peer details: Left/Right the previous or next peer, Up/Down a VLAN
    /// of its tunnel, Enter opens it, PgUp/PgDn scroll its facts.
    fn on_peer_key(
        &mut self,
        name: String,
        vlan: Option<u16>,
        scroll: u16,
        key: &KeyEvent,
        fx: &mut Vec<Effect>,
    ) -> Option<Modal> {
        // Only where they do not fit, as drawn last.
        let max = self.scrolls.peer_max.get();
        let moved = match key.code {
            KeyCode::PageUp => Some(scroll.min(max).saturating_sub(5)),
            KeyCode::PageDown => Some(scroll.saturating_add(5).min(max)),
            _ => None,
        };
        if let Some(scroll) = moved {
            return Some(Modal::Peer { name, vlan, scroll });
        }
        let peers: Vec<String> = self
            .status
            .as_ref()
            .map(|s| s.peers.iter().map(|p| p.name.clone()).collect())
            .unwrap_or_default();
        let vids: Vec<u16> = self
            .vlan_traffic
            .as_ref()
            .filter(|t| t.available)
            .map(|t| {
                traffic::peer_vlans(t, &name)
                    .iter()
                    .map(|p| p.vid)
                    .collect()
            })
            .unwrap_or_default();
        let at = vlan
            .and_then(|v| vids.iter().position(|x| *x == v))
            .unwrap_or_default();
        if let Some(n) = nav(key.code, at, vids.len(), self.scrolls.peer_vlans.page()) {
            return Some(Modal::Peer {
                name,
                vlan: vids.get(n).copied(),
                scroll,
            });
        }
        match key.code {
            KeyCode::Esc | KeyCode::Char('q') => None,
            KeyCode::Char('z') => {
                self.next_range();
                Some(Modal::Peer { name, vlan, scroll })
            }
            KeyCode::Char('t') => {
                self.tune(name.clone(), fx);
                Some(Modal::Peer { name, vlan, scroll })
            }
            KeyCode::Char('n') => {
                self.toggle_tunnel_mode(&name, fx);
                Some(Modal::Peer { name, vlan, scroll })
            }
            KeyCode::Char('s') => {
                self.tunnel_form(&name, None)
                    .or(Some(Modal::Peer { name, vlan, scroll }))
            }
            KeyCode::Char('b') => self
                .tunnel_form(&name, Some("loss_budget"))
                .or(Some(Modal::Peer { name, vlan, scroll })),
            KeyCode::Char('l') => {
                self.cycle_relay_queue(&name, fx);
                Some(Modal::Peer { name, vlan, scroll })
            }
            KeyCode::Enter => match vids.get(at) {
                Some(&vid) => {
                    self.request_vlan_traffic(fx);
                    self.request_macs(fx);
                    Some(Modal::Vlan {
                        vid,
                        back: Some(name),
                    })
                }
                None => Some(Modal::Peer { name, vlan, scroll }),
            },
            KeyCode::Left | KeyCode::Right => {
                let here = peers.iter().position(|p| *p == name).unwrap_or_default();
                let next = if key.code == KeyCode::Left {
                    here.saturating_sub(1)
                } else {
                    (here + 1).min(peers.len().saturating_sub(1))
                };
                match peers.get(next) {
                    Some(other) if *other != name => Some(Modal::Peer {
                        name: other.clone(),
                        vlan: None,
                        scroll: 0,
                    }),
                    _ => Some(Modal::Peer { name, vlan, scroll }),
                }
            }
            _ => Some(Modal::Peer { name, vlan, scroll }),
        }
    }

    /// The tunnel to the peer `name` always through NAT, or back to `auto`:
    /// a setting of this host (local.toml), applied at once like the others
    /// (`c` keeps it).
    pub(super) fn toggle_tunnel_mode(&mut self, name: &str, fx: &mut Vec<Effect>) {
        use wanderlan_core::config::TunnelPin;
        let Some(mut new) = self.running.as_ref().and_then(Draft::from_running) else {
            self.not_configured();
            return;
        };
        let peer = match new.network.find(name) {
            Ok(site) => site.id,
            Err(e) => {
                self.say(MessageKind::Error, e);
                return;
            }
        };
        let pin = if new.local.pinned_nat(peer) {
            TunnelPin::Auto
        } else {
            TunnelPin::Nat
        };
        new.local.set_tunnel_pin(peer, pin);
        new.revalidate();
        self.apply_setting(&new, fx);
    }

    /// The relay queue of the tunnel to the peer `name` the next of auto,
    /// off (throughput first) and 10 ms (latency first): a setting of this
    /// host (local.toml), applied at once like the others (`c` keeps it).
    fn cycle_relay_queue(&mut self, name: &str, fx: &mut Vec<Effect>) {
        let Some(mut new) = self.running.as_ref().and_then(Draft::from_running) else {
            self.not_configured();
            return;
        };
        let peer = match new.network.find(name) {
            Ok(site) => site.id,
            Err(e) => {
                self.say(MessageKind::Error, e);
                return;
            }
        };
        let queue = new.local.relay_queue(peer).next();
        new.local.set_relay_queue(peer, queue);
        new.revalidate();
        self.apply_setting(&new, fx);
    }

    /// The settings of the tunnel to the peer `name` (local.toml), applied
    /// at once when saved (`c` keeps them), on the field `key`. A refused
    /// form comes back as it was.
    fn tunnel_form(&mut self, name: &str, key: Option<&str>) -> Option<Modal> {
        let Some(running) = self.running.as_ref().and_then(Draft::from_running) else {
            self.not_configured();
            return None;
        };
        let peer = match running.network.find(name) {
            Ok(site) => site.id,
            Err(e) => {
                self.say(MessageKind::Error, e);
                return None;
            }
        };
        let mut fresh = Form::tunnel(&running, peer).with_box_queue(self.box_queue(name));
        if let Some(key) = key {
            fresh.focus_on(key);
        }
        let form = match self.setting_pending.take() {
            Some(p) if !self.setting_applying() && p.kind == fresh.kind => p,
            other => {
                self.setting_pending = other;
                fresh
            }
        };
        Some(Modal::Form(form))
    }

    /// The relay queue that the tunnel to the peer `name` has from the box's
    /// environment, as the daemon says (none where the tunnel sets its own).
    pub fn box_queue(&self, name: &str) -> Option<u32> {
        let relay = self.peer(name)?.relay.as_ref()?;
        relay.queue_ms.filter(|_| relay.queue_env)
    }

    /// The form of the site `index` of `draft`, with the box's relay queue
    /// where its tunnel there has one.
    pub(super) fn site_form(&self, draft: &Draft, index: usize) -> Form {
        let queue = draft
            .network
            .sites
            .get(index)
            .and_then(|s| self.box_queue(&self.running_name(s.id)));
        Form::site(draft, Some(index)).with_box_queue(queue)
    }

    /// The VLAN window: Up/Down the previous or next VLAN, m its MAC
    /// addresses, b the address of this box there, Esc back to the peer.
    fn on_vlan_key(
        &mut self,
        vid: u16,
        back: Option<String>,
        key: &KeyEvent,
        fx: &mut Vec<Effect>,
    ) -> Option<Modal> {
        let page = isize::try_from(self.scrolls.vlan_ports.page()).unwrap_or(1);
        let step = match key.code {
            KeyCode::Up | KeyCode::Char('k') => -1,
            KeyCode::Down | KeyCode::Char('j') => 1,
            // The ports table scrolls (Up/Down choose the VLAN).
            KeyCode::PageUp => {
                self.scrolls.vlan_ports.scroll_by(-page);
                return Some(Modal::Vlan { vid, back });
            }
            KeyCode::PageDown => {
                self.scrolls.vlan_ports.scroll_by(page);
                return Some(Modal::Vlan { vid, back });
            }
            KeyCode::Esc => {
                return back.map(|name| Modal::Peer {
                    name,
                    vlan: Some(vid),
                    scroll: 0,
                });
            }
            KeyCode::Char('q') => return None,
            KeyCode::Char('z') => {
                self.next_range();
                return Some(Modal::Vlan { vid, back });
            }
            KeyCode::Char('b') => {
                return self
                    .box_interface_of(vid)
                    .or(Some(Modal::Vlan { vid, back }));
            }
            KeyCode::Char('m') => {
                self.macs.filter.set(format!("vlan:{vid}"));
                self.macs.select(0);
                self.set_view(View::Macs, fx);
                return None;
            }
            _ => return Some(Modal::Vlan { vid, back }),
        };
        let vid = traffic::next_vlan(&self.vlans_here(), vid, step);
        Some(Modal::Vlan { vid, back })
    }

    /// Every VLAN on a port of this site, ascending: on its trunk (also
    /// its own ones) and in its tunnels.
    fn vlans_here(&self) -> Vec<u16> {
        use wanderlan_core::topology;
        let Some((network, me)) = self
            .running
            .as_ref()
            .and_then(|r| r.network.as_ref().zip(r.local.self_id))
        else {
            return Vec::new();
        };
        let Some(site) = network.site(me) else {
            return Vec::new();
        };
        let mut ids: std::collections::BTreeSet<u16> = network.vlans_of(site).iter().collect();
        ids.extend(network.own_vlans(site).iter());
        for tunnel in topology::tunnels_for(network, me) {
            if let Some(vlans) = topology::tunnel_vlans(network, me, tunnel.peer.id) {
                ids.extend(vlans.iter());
            }
        }
        ids.into_iter().collect()
    }

    /// The network shown (the default one until the status tells).
    pub fn network_name(&self) -> String {
        self.status.as_ref().map_or_else(
            || wanderlan_core::api::DEFAULT_NETWORK.to_string(),
            |s| s.network.clone(),
        )
    }

    fn on_networks_key(
        &mut self,
        selected: usize,
        key: &KeyEvent,
        fx: &mut Vec<Effect>,
    ) -> Option<Modal> {
        let count = self.networks.len();
        if let Some(n) = nav(key.code, selected, count, count.max(1)) {
            return Some(Modal::Networks { selected: n });
        }
        match key.code {
            KeyCode::Esc | KeyCode::Char('q' | 'B') => None,
            KeyCode::Enter => {
                let Some(chosen) = self.networks.get(selected).map(|n| n.name.clone()) else {
                    return Some(Modal::Networks { selected });
                };
                if chosen == self.network_name() {
                    return None;
                }
                // What would be lost stays: the other network waits.
                let losses = self.quit_losses();
                if !losses.is_empty() {
                    self.say(
                        MessageKind::Error,
                        format!("Not switched to network {chosen}: {}", losses.join(" ")),
                    );
                    return None;
                }
                let default = chosen == wanderlan_core::api::DEFAULT_NETWORK;
                fx.push(Effect::SwitchNetwork((!default).then_some(chosen)));
                None
            }
            _ => Some(Modal::Networks { selected }),
        }
    }

    /// The state of the UPnP gateway of the breakout with router end
    /// `router` (this site).
    pub fn upnp_of(&self, router: &str) -> Option<&wanderlan_core::api::UpnpStatus> {
        self.status
            .as_ref()?
            .breakout
            .iter()
            .find(|b| b.router == router)?
            .upnp
            .as_ref()
    }

    /// `p` in the breakouts: the ports the devices opened at the selected
    /// one (only those of this site are known here).
    pub(super) fn open_upnp_ports(&mut self, selected: Option<(SiteId, u16)>) {
        let Some((site, vid)) = selected else {
            self.say(MessageKind::Info, "No VLAN breaks out yet: n chooses one.");
            return;
        };
        let Some(draft) = &self.draft else {
            self.not_configured();
            return;
        };
        let label = draft.network.label(site);
        let upnp = draft
            .network
            .site(site)
            .and_then(|s| s.breakout.get(&vid))
            .is_some_and(|b| b.upnp);
        let text = if Some(site) != draft.local.self_id {
            format!(
                "The ports of {label} are known only there: its terminal UI, or wanderlan upnp."
            )
        } else if !upnp {
            format!("UPnP is off for VLAN {vid}: Enter, field UPnP, turns it on.")
        } else {
            let router = self.status.as_ref().and_then(|st| {
                st.breakout
                    .iter()
                    .find(|b| b.vid == vid && b.upnp.is_some())
                    .map(|b| b.router.clone())
            });
            match router {
                Some(router) => {
                    self.modal = Some(Modal::UpnpPorts {
                        router,
                        selected: 0,
                    });
                    return;
                }
                None => {
                    format!("The breakout of VLAN {vid} is not in place yet (see the overview).")
                }
            }
        };
        self.say(MessageKind::Info, text);
    }

    /// Keys of the window of the ports of a breakout.
    fn on_upnp_ports_key(
        &mut self,
        router: String,
        selected: usize,
        key: &KeyEvent,
    ) -> Option<Modal> {
        let mappings = self
            .upnp_of(&router)
            .map(|u| u.mappings.clone())
            .unwrap_or_default();
        if let Some(n) = nav(
            key.code,
            selected,
            mappings.len(),
            self.scrolls.upnp_ports.page(),
        ) {
            return Some(Modal::UpnpPorts {
                router,
                selected: n,
            });
        }
        let chosen = mappings.get(selected);
        match key.code {
            KeyCode::Esc | KeyCode::Char('q' | 'p') => None,
            KeyCode::Char('d') | KeyCode::Delete if chosen.is_some() => {
                let m = chosen?;
                Some(Modal::Ask(Ask {
                    title: "Close port".into(),
                    text: format!(
                        "Close {} {} → {}:{}? A device that still wants it asks for it again.",
                        m.proto.upper(),
                        m.external,
                        m.client,
                        m.port
                    ),
                    action: AskAction::ClosePorts {
                        router,
                        port: Some((m.proto, m.external)),
                        device: None,
                        selected,
                    },
                }))
            }
            KeyCode::Char('D') if chosen.is_some() => {
                let client = chosen?.client;
                let count = mappings.iter().filter(|m| m.client == client).count();
                Some(Modal::Ask(Ask {
                    title: "Close the ports of a device".into(),
                    text: format!(
                        "Close all {count} port{} of {client}?",
                        if count == 1 { "" } else { "s" }
                    ),
                    action: AskAction::ClosePorts {
                        router,
                        port: None,
                        device: Some(client.to_string()),
                        selected,
                    },
                }))
            }
            KeyCode::Char('e') => {
                let vid = self
                    .status
                    .as_ref()
                    .and_then(|st| st.breakout.iter().find(|b| b.router == router))
                    .map(|b| b.vid);
                let me = self.draft.as_ref().and_then(|d| d.local.self_id);
                if let (Some(vid), Some(me)) = (vid, me) {
                    self.edit_breakout((me, vid));
                    return self.modal.take();
                }
                Some(Modal::UpnpPorts { router, selected })
            }
            _ => Some(Modal::UpnpPorts { router, selected }),
        }
    }

    fn on_invites_key(&mut self, selected: usize, key: &KeyEvent) -> Option<Modal> {
        let count = self.invitations.len();
        if let Some(n) = nav(key.code, selected, count, self.scrolls.invites.page()) {
            return Some(Modal::Invites { selected: n });
        }
        let selected = match key.code {
            KeyCode::Esc | KeyCode::Char('q') => return None,
            KeyCode::Char('n' | 'i') => {
                self.invite();
                return self.modal.take();
            }
            KeyCode::Char('d') | KeyCode::Delete => {
                if let Some(inv) = self.invitations.get(selected) {
                    return Some(Modal::Ask(Ask {
                        title: "Delete invitation".into(),
                        text: format!(
                            "Delete the invitation {}? Its code no longer works.",
                            inv.code
                        ),
                        action: AskAction::DeleteInvite {
                            code: inv.code.clone(),
                            selected,
                        },
                    }));
                }
                selected
            }
            _ => selected,
        };
        Some(Modal::Invites { selected })
    }

    fn on_review_key(
        &mut self,
        mut review: Review,
        key: &KeyEvent,
        fx: &mut Vec<Effect>,
    ) -> Option<Modal> {
        match &review.state {
            ReviewState::Applying => {}
            ReviewState::Applied(_) => match key.code {
                KeyCode::Esc | KeyCode::Enter => return None,
                KeyCode::Char('c') => {
                    self.confirm(fx);
                    return None;
                }
                KeyCode::Char('r') => return self.ask_rollback(),
                _ => {}
            },
            ReviewState::Ready | ReviewState::Failed(_) => match key.code {
                // Closed: no apply follows once a change of the daemon's
                // own settled.
                KeyCode::Esc | KeyCode::Char('n') => {
                    self.apply_when_settled = false;
                    return None;
                }
                KeyCode::Enter | KeyCode::Char('y') => self.start_apply(&mut review, fx),
                _ => {}
            },
        }
        review.scroll_key(key.code);
        Some(Modal::Review(review))
    }

    fn on_answer(&mut self, action: AskAction, fx: &mut Vec<Effect>) {
        match action {
            AskAction::Quit => fx.push(Effect::Quit),
            AskAction::Discard => {
                self.draft = self.running.as_ref().and_then(Draft::from_running);
                self.clamp_selection();
                self.say(MessageKind::Info, "Draft discarded.");
            }
            AskAction::DeleteSite(id) => {
                let index = self
                    .draft
                    .as_ref()
                    .and_then(|d| d.network.sites.iter().position(|s| s.id == id));
                if let Some(site) = index.and_then(|i| self.draft.as_mut()?.remove_site(i)) {
                    self.say(
                        MessageKind::Info,
                        format!("Site {} removed from the draft.", site.name),
                    );
                }
                self.clamp_selection();
            }
            AskAction::DeleteMap(map) => {
                let found = self.draft.as_ref().and_then(|d| {
                    let index = d.network.maps.iter().position(|m| *m == map)?;
                    Some((index, d.network.label(map.site)))
                });
                if let Some((index, name)) = found
                    && self.draft.as_mut().is_some_and(|d| d.remove_map(index))
                {
                    self.say(
                        MessageKind::Info,
                        format!(
                            "The mapping of {name} (source VLAN {} = mapped VLAN {}) is removed from the draft.",
                            map.shared, map.local
                        ),
                    );
                }
                self.clamp_selection();
            }
            AskAction::DeleteForward(site, forward) => {
                if let Some(draft) = &mut self.draft
                    && let Some(entry) = draft.network.site_mut(site)
                    && let Some(i) = entry.forward.iter().position(|f| *f == forward)
                {
                    entry.forward.remove(i);
                    draft.revalidate();
                    let name = draft.network.label(site);
                    self.say(
                        MessageKind::Info,
                        format!(
                            "{name} forwards {} no more (in the draft; a applies).",
                            forward.title()
                        ),
                    );
                }
                self.clamp_selection();
            }
            AskAction::DeleteBreakout(site, vid) => {
                if let Some(draft) = &mut self.draft
                    && let Some(entry) = draft.network.site_mut(site)
                    && entry.breakout.remove(&vid).is_some()
                {
                    draft.revalidate();
                    let name = draft.network.label(site);
                    self.say(
                        MessageKind::Info,
                        format!(
                            "{name}: VLAN {vid} goes through the tunnel again (in the draft; a applies)."
                        ),
                    );
                }
                self.clamp_selection();
            }
            AskAction::Unblock(port) => {
                fx.push(Effect::Request(Request::Unblock(UnblockParams { port })));
            }
            AskAction::Reset if self.busy.is_none() => {
                self.busy = Some(Busy::Resetting);
                fx.push(Effect::Request(Request::Reset));
            }
            AskAction::Reset => {}
            AskAction::Rollback => self.rollback(fx),
            AskAction::ConfirmIdentity { site, key } => self.confirm_identity(site, key, fx),
            AskAction::EncryptAll(on) => self.encrypt_all(on),
            AskAction::DeleteBoxInterface(at) => self.remove_box_interface(at, fx),
            AskAction::DeleteInvite { code, .. } => {
                fx.push(Effect::Request(Request::DeleteInvite(InviteParams {
                    code,
                })));
            }
            AskAction::ClosePorts {
                router,
                port,
                device,
                ..
            } => {
                fx.push(Effect::Request(Request::UpnpClose(
                    wanderlan_core::api::UpnpCloseParams {
                        router,
                        port,
                        device,
                    },
                )));
            }
            AskAction::DiscardInput(_) | AskAction::DiscardPorts(_) => {}
        }
    }

    /// Keys of the site details: Up/Down the previous or next site (as in
    /// Sites), `e` edits it.
    fn on_site_key(&mut self, name: String, scroll: u16, key: &KeyEvent) -> Option<Modal> {
        let names: Vec<String> = self
            .visible_sites()
            .into_iter()
            .filter_map(|(i, _)| {
                let d = self.draft.as_ref()?;
                d.network.sites.get(i).map(|s| d.network.label(s.id))
            })
            .collect();
        // The site of the window, by its label.
        let site = self
            .draft
            .as_ref()
            .and_then(|d| d.network.find(&name).ok())
            .map(|s| s.id);
        let index_of = |app: &Self, id: Option<SiteId>| {
            let id = id?;
            app.draft
                .as_ref()?
                .network
                .sites
                .iter()
                .position(|s| s.id == id)
        };
        match key.code {
            KeyCode::Esc | KeyCode::Enter | KeyCode::Char('q') => None,
            // A long site scrolls; Up/Down stay the next site.
            KeyCode::PageDown => Some(Modal::Site {
                name,
                scroll: scroll.saturating_add(5).min(self.scrolls.site_max.get()),
            }),
            KeyCode::PageUp => Some(Modal::Site {
                name,
                scroll: scroll.saturating_sub(5),
            }),
            KeyCode::Char('e') => {
                let index = index_of(self, site);
                match (index, site) {
                    // As `e` in Sites: where it is, or its tunnel.
                    (Some(i), Some(id)) if self.may_edit(id) => {
                        self.sites_selected = i;
                        let draft = self.draft.as_ref()?;
                        Some(Modal::Form(self.site_form(draft, i)))
                    }
                    _ => Some(Modal::Site { name, scroll }),
                }
            }
            KeyCode::Char('N') => {
                let index = index_of(self, site);
                match (index, site) {
                    (Some(i), Some(id)) if self.may_rename(id) => {
                        self.sites_selected = i;
                        let draft = self.draft.as_ref()?;
                        Some(Modal::Form(Form::rename(draft, i)))
                    }
                    _ => Some(Modal::Site { name, scroll }),
                }
            }
            code => {
                let at = names.iter().position(|n| *n == name).unwrap_or_default();
                let next = nav(code, at, names.len(), 1)
                    .and_then(|i| names.get(i).cloned())
                    .unwrap_or_else(|| name.clone());
                if let Some(i) = self.draft.as_ref().and_then(|d| {
                    d.network
                        .sites
                        .iter()
                        .position(|s| d.network.label(s.id) == next)
                }) {
                    self.sites_selected = i;
                }
                // Another site starts at the top; any other key keeps it.
                let scroll = if next == name { scroll } else { 0 };
                Some(Modal::Site { name: next, scroll })
            }
        }
    }
}
