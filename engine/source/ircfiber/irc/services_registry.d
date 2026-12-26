module ircfiber.irc.services_registry;

import ircfiber.irc.services : setLegacyAuthTerminalClassifier;
import ircfiber.irc.services_grammar : preloadAnopeCatalogs;
import ircfiber.irc.services_channel : registerChannelServicesOperations;
import ircfiber.irc.services_identity : registerIdentityServicesOperations;
import ircfiber.irc.services_join_assist : registerJoinAssistOperations;
import ircfiber.irc.services_moderation : registerModerationOperations;
import ircfiber.irc.services_staff : registerStaffServicesOperations;
import ircfiber.irc.services_atheme_bot : registerAthemeBotOperations;
import ircfiber.irc.services_atheme_channel : registerAthemeChannelOperations;
import ircfiber.irc.services_atheme_identity : identityAuthTerminal, registerAthemeIdentityOperations;
import ircfiber.irc.services_atheme_group : registerAthemeFanoutOperations;
import ircfiber.irc.services_atheme_personal : registerAthemePersonalOperations;

/// Install the actual-user command adapters before connections are loaded.
void initializeServicesOperations() {
    preloadAnopeCatalogs();
    setLegacyAuthTerminalClassifier(&identityAuthTerminal);
    registerChannelServicesOperations();
    registerIdentityServicesOperations();
    registerJoinAssistOperations();
    registerModerationOperations();
    registerStaffServicesOperations();
    registerAthemeBotOperations();
    registerAthemeChannelOperations();
    registerAthemeIdentityOperations();
    registerAthemePersonalOperations();
    registerAthemeFanoutOperations();
}
