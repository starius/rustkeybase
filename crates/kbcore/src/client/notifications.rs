//! Explicit server-synchronized per-conversation notification changes.

use super::*;
use crate::chat::notifications::{self, ChatNotifications};

impl Client {
    /// Change desktop/mobile notification preferences without changing mute status.
    /// Read the conversation back after the one remote write, then publish its fresh summary.
    pub async fn set_chat_notifications(
        &self,
        conv: &str,
        settings: ChatNotifications,
    ) -> Result<ConvSummary> {
        let id = hex::decode(conv).map_err(client_err)?;
        if id.len() != 32 {
            return Err(client_err(
                "notification settings require a 32-byte conversation id",
            ));
        }
        let o = self.online().await?;
        o.guard(timed("notification settings", async {
            // Resolve the selected conversation before making the explicit mutation.
            o.conversation(&id).await?;
            notifications::set(&o.rpc().await?, &id, settings).await?;
            let conv = o.refresh_conversation(&id).await?;
            let summary = o.summary(&conv).await;
            o.emit(Event::ConvMetadataUpdated(summary.clone()));
            Ok(summary)
        }))
        .await
    }
}
