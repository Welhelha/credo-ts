import { CredoError } from '@credo-ts/core'
import type { DidCommMessageHandler, DidCommMessageHandlerInboundMessage } from '../../../handlers'
import { DidCommTrustPingMessage, DidCommTrustPingV2Message } from '../messages'
import { DidCommDidExchangeState } from '../models'
import type { DidCommConnectionService, DidCommTrustPingService } from '../services'

export class DidCommTrustPingMessageHandler implements DidCommMessageHandler {
  private trustPingService: DidCommTrustPingService
  private connectionService: DidCommConnectionService
  public supportedMessages = [DidCommTrustPingMessage, DidCommTrustPingV2Message]

  public constructor(trustPingService: DidCommTrustPingService, connectionService: DidCommConnectionService) {
    this.trustPingService = trustPingService
    this.connectionService = connectionService
  }

  public async handle(messageContext: DidCommMessageHandlerInboundMessage<DidCommTrustPingMessageHandler>) {
    const { connection, recipientKey, message, agentContext } = messageContext
    if (!connection) {
      // A DIDComm v2 message from an unknown or anonymous (anoncrypt) sender has no connection, so there is nobody to answer.
      // A ping that asks for no response needs neither: https://identity.foundation/didcomm-messaging/spec/v2.1/#trust-ping-protocol-20
      if (message instanceof DidCommTrustPingV2Message && !message.responseRequested) {
        agentContext.config.logger.debug('Received a connectionless trust ping 2.0 that asks for no response', {
          messageId: message.id,
        })
        return
      }
      throw new CredoError(`Connection for verkey ${recipientKey?.fingerprint} not found!`)
    }

    // TODO: This is better addressed in a middleware of some kind because
    // any message can transition the state to complete, not just an ack or trust ping
    if (connection.state === DidCommDidExchangeState.ResponseSent) {
      await this.connectionService.updateState(
        messageContext.agentContext,
        connection,
        DidCommDidExchangeState.Completed
      )
    }

    return this.trustPingService.processPing(messageContext, connection)
  }
}
