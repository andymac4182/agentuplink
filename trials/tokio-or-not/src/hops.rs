// Included after body.rs by the lanes that can also run with the product's tasks.
/// The product's way: a task for the call, one for its answer, and every order
/// and every piece through the task that owns all calls.
fn exchange(id: u32, exit: usize, kind: u8, body: bytes::Bytes, back: UnboundedSender<Event>, shared: Arc<Shared>) {
    spawn(async move {
        let (own, mut answers) = unbounded_channel::<Event>();
        shared.order(exit, Order::Open { call: id, kind, body, back: own });
        let (pump, mut pieces) = tokio::sync::mpsc::channel::<Event>(8);
        spawn(async move {
            while let Some(it) = pieces.recv().await {
                let _ = back.send(it);
            }
        });
        let mut left = u64::MAX;
        while left > 0 {
            let Some(event) = answers.recv().await else { break };
            match &event.what {
                What::Head(length) => left = *length,
                What::Data(body) => left -= body.len() as u64,
                What::Lost => left = 0,
            }
            if pump.send(event).await.is_err() { break }
        }
    });
}

async fn owner(mut inbox: tokio::sync::mpsc::UnboundedReceiver<ToOwner>, shared: Arc<Shared>) {
    let mut calls = HashMap::new();
    while let Some(it) = inbox.recv().await {
        match it {
            ToOwner::Order(exit, order) => {
                if let Order::Open { call, back, .. } = &order {
                    calls.insert(*call, (back.clone(), u64::MAX));
                }
                if let Order::Cancel { call } = &order {
                    calls.remove(call);
                }
                if let Some(it) = shared.exits.get(exit).and_then(|it| it.get()) {
                    let _ = it.send(order);
                }
            }
            ToOwner::Event(event) => {
                let call = event.call;
                let Some((back, left)) = calls.get_mut(&call) else { continue };
                match &event.what {
                    What::Head(length) => *left = *length,
                    What::Data(body) => *left -= body.len() as u64,
                    What::Lost => *left = 0,
                }
                let _ = back.send(event);
                if *left == 0 { calls.remove(&call); }
            }
        }
    }
}

