/* SPDX-License-Identifier: CC0-1.0
 * GUI Nexus Lite fase L4 con FLTK 1.3 estatico: ventana de
 * contactos i conversacion sobre la misma libreria cliente k
 * usa la CLI (src/client.c), sin duplicar protocolo. Un solo
 * hilo: el sondeo del rele se ace en el hilo de la ventana con
 * un temporizador, asi k mientras sondea la ventana espera;
 * es el precio de no gastar hilos ni memoria en un Pentium III.
 * La conversacion k se enseña es la de esta sesion, con tope
 * fijo, por k Lite todabia no guarda historial en disco. */
#include <FL/Fl.H>
#include <FL/Fl_Box.H>
#include <FL/Fl_Browser.H>
#include <FL/Fl_Button.H>
#include <FL/Fl_Check_Button.H>
#include <FL/Fl_Input.H>
#include <FL/Fl_Multiline_Input.H>
#include <FL/Fl_Secret_Input.H>
#include <FL/Fl_Text_Buffer.H>
#include <FL/Fl_Text_Display.H>
#include <FL/Fl_Window.H>
#include <cstdio>
#include <cstring>

#include "nexus_lite/client.h"

namespace {

const int kPollSeconds = 20;
const int kConversationMax = 65536;

struct App {
    Fl_Window *window;
    Fl_Input *dir;
    Fl_Secret_Input *password;
    Fl_Input *alias;
    Fl_Input *relay;
    Fl_Browser *contacts;
    Fl_Text_Buffer *conversation;
    Fl_Text_Display *display;
    Fl_Input *message;
    Fl_Box *status;
    char ids[NL_CLIENT_MAX_CONTACTS][33];
    char aliases[NL_CLIENT_MAX_CONTACTS][NL_CLIENT_ALIAS_MAX + 1];
    size_t contact_count;
    int busy;
    int dialog_open;
    /* Captura para dialogos (tarjeta, solicitud de vinculacion):
     * si capture es 1 la salida del comando ba a capture_text
     * en vez de a la conversacion. */
    int capture;
    char capture_text[32768];
    size_t capture_len;
};

App app;

void set_status(const char *text)
{
    app.status->copy_label(text);
    app.status->redraw();
}

void append_conversation(const char *text, size_t len)
{
    char chunk[4096];
    while (len > 0) {
        size_t n = len < sizeof(chunk) - 1 ? len : sizeof(chunk) - 1;
        memcpy(chunk, text, n);
        chunk[n] = '\0';
        app.conversation->append(chunk);
        text += n;
        len -= n;
    }
    /* Tope fijo de sesion: se tira la mitad vieja, k la RAM
     * no crece por mucho k se able. */
    if (app.conversation->length() > kConversationMax)
        app.conversation->remove(0, kConversationMax / 2);
    app.display->scroll(app.conversation->count_lines(
                            0, app.conversation->length()),
                        0);
}

void sink(void *ctx, const char *text, size_t len, int is_error)
{
    (void)ctx;
    (void)is_error;
    if (app.capture) {
        size_t room = sizeof(app.capture_text) - 1 - app.capture_len;
        size_t n = len < room ? len : room;
        memcpy(app.capture_text + app.capture_len, text, n);
        app.capture_len += n;
        app.capture_text[app.capture_len] = '\0';
        return;
    }
    append_conversation(text, len);
}

int run_command(int argc, char **argv)
{
    int rc;
    app.busy = 1;
    Fl::check();
    rc = nl_cli_main(argc, argv);
    app.busy = 0;
    return rc;
}

void refresh_contacts()
{
    size_t i;
    app.contacts->clear();
    app.contact_count = 0;
    if (!nl_client_unlocked()) return;
    if (nl_client_contacts(app.aliases, app.ids,
                           NL_CLIENT_MAX_CONTACTS,
                           &app.contact_count) != 0) {
        set_status("No se pudieron cargar los contactos");
        return;
    }
    for (i = 0; i < app.contact_count; i++)
        app.contacts->add(app.aliases[i]);
    if (app.contact_count > 0) app.contacts->select(1);
}

void do_poll()
{
    char *argv[] = {(char *)"nexus-lite", (char *)"poll",
                    (char *)app.dir->value(), NULL};
    if (!nl_client_unlocked() || app.busy || app.dialog_open) return;
    set_status("Sondeando el relé…");
    if (run_command(3, argv) == 0) {
        refresh_contacts();
        set_status("Desbloqueado");
    } else {
        set_status("Sin respuesta del relé o nada nuevo");
    }
}

void poll_timer(void *)
{
    do_poll();
    Fl::repeat_timeout(kPollSeconds, poll_timer, NULL);
}

void on_unlock(Fl_Widget *, void *)
{
    if (app.busy) return;
    nl_client_set_password(app.password->value());
    set_status("Desbloqueando (KDF)…");
    Fl::check();
    if (nl_client_unlock(app.dir->value()) != 0) {
        nl_client_set_password(NULL);
        set_status("No se pudo abrir el vault: contraseña o carpeta");
        return;
    }
    /* El vault ya esta abierto: la contraseña no se keda en
     * memoria mientras se usa la ventana. */
    nl_client_set_password(NULL);
    app.password->value("");
    refresh_contacts();
    set_status("Desbloqueado");
    do_poll();
}

void on_create(Fl_Widget *, void *)
{
    char *argv[] = {(char *)"nexus-lite", (char *)"init",
                    (char *)app.dir->value(),
                    (char *)app.alias->value(),
                    (char *)app.relay->value(), NULL};
    int argc = app.relay->value()[0] != '\0' ? 5 : 4;
    if (app.busy) return;
    if (app.alias->value()[0] == '\0') {
        set_status("Pon un alias para crear la identidad");
        return;
    }
    nl_client_set_password(app.password->value());
    set_status("Creando identidad (KDF calibrado)…");
    if (run_command(argc, argv) != 0) {
        nl_client_set_password(NULL);
        set_status("No se pudo crear: ¿ya hay una identidad ahí?");
        return;
    }
    on_unlock(NULL, NULL);
}

void on_lock(Fl_Widget *, void *)
{
    nl_client_lock();
    app.password->value("");
    app.contacts->clear();
    app.contact_count = 0;
    app.conversation->text("");
    set_status("Bloqueado");
}

void on_send(Fl_Widget *, void *)
{
    int selected = app.contacts->value();
    const char *text = app.message->value();
    char *argv[] = {(char *)"nexus-lite", (char *)"send",
                    (char *)app.dir->value(), NULL, NULL, NULL};
    char echo[4400];
    if (!nl_client_unlocked() || app.busy) return;
    if (selected < 1 || (size_t)selected > app.contact_count) {
        set_status("Elige un contacto");
        return;
    }
    if (text[0] == '\0') return;
    argv[3] = app.ids[selected - 1];
    argv[4] = (char *)text;
    set_status("Enviando…");
    if (run_command(5, argv) == 0) {
        snprintf(echo, sizeof(echo), "yo -> %s: %s\n",
                 app.aliases[selected - 1], text);
        append_conversation(echo, strlen(echo));
        app.message->value("");
        set_status("Desbloqueado");
    } else {
        set_status("No salió: queda en cola o revisa el relé");
    }
}

void on_poll_button(Fl_Widget *, void *)
{
    do_poll();
}

/* Dialogo modal con texto para copiar o pegar. Devuelve 1 si
 * se pulso el boton principal i deja lo pegado en out. */
int text_dialog(const char *title, const char *initial, int editable,
                const char *ok_label, char *out, size_t out_cap,
                int *allow_private)
{
    Fl_Window dialog(560, 420, title);
    Fl_Multiline_Input input(10, 10, 540, 340);
    Fl_Check_Button private_check(10, 358, 300, 24,
                                  "Permitir direcciones privadas");
    Fl_Button ok(360, 380, 90, 30, ok_label);
    Fl_Button cancel(460, 380, 90, 30, "Cancelar");
    int accepted = 0;
    input.value(initial);
    if (!editable) input.readonly(1);
    if (allow_private == NULL) private_check.hide();
    dialog.end();
    dialog.set_modal();
    app.dialog_open = 1;
    dialog.show();
    while (dialog.shown()) {
        Fl_Widget *widget = Fl::readqueue();
        if (widget == &ok) {
            accepted = 1;
            break;
        }
        if (widget == &cancel) break;
        Fl::wait();
    }
    if (accepted && out != NULL) {
        const char *value = input.value();
        size_t len = strlen(value);
        if (len >= out_cap) len = out_cap - 1;
        memcpy(out, value, len);
        out[len] = '\0';
    }
    if (allow_private != NULL)
        *allow_private = private_check.value() ? 1 : 0;
    app.dialog_open = 0;
    dialog.hide();
    return accepted;
}

void capture_command(int argc, char **argv)
{
    app.capture = 1;
    app.capture_len = 0;
    app.capture_text[0] = '\0';
    run_command(argc, argv);
    app.capture = 0;
}

void on_card(Fl_Widget *, void *)
{
    char *argv[] = {(char *)"nexus-lite", (char *)"card",
                    (char *)app.dir->value(), (char *)"--account",
                    NULL};
    if (!nl_client_unlocked() || app.busy) return;
    capture_command(4, argv);
    if (app.capture_len == 0) {
        char *plain[] = {(char *)"nexus-lite", (char *)"card",
                         (char *)app.dir->value(), NULL};
        capture_command(3, plain);
    }
    text_dialog("Mi tarjeta (cópiala y pásala)", app.capture_text, 0,
                "Cerrar", NULL, 0, NULL);
}

void on_add_contact(Fl_Widget *, void *)
{
    static char text[24576];
    int allow_private = 0;
    if (!nl_client_unlocked() || app.busy) return;
    if (!text_dialog("Añadir contacto: pega su tarjeta", "", 1,
                     "Guardar", text, sizeof(text), &allow_private))
        return;
    app.busy = 1;
    if (nl_client_add_contact_text(app.dir->value(), text,
                                   allow_private) == 0) {
        refresh_contacts();
        set_status("Contacto guardado");
    } else {
        set_status("Tarjeta no válida o rechazada");
    }
    app.busy = 0;
    memset(text, 0, sizeof(text));
}

void on_link(Fl_Widget *, void *)
{
    char *argv[] = {(char *)"nexus-lite", (char *)"link-request",
                    (char *)app.dir->value(), NULL};
    static char response[28672];
    if (!nl_client_unlocked() || app.busy) return;
    capture_command(3, argv);
    if (app.capture_len == 0) {
        set_status("Ya estás vinculado o no se pudo pedir");
        return;
    }
    if (!text_dialog("Vincular: enseña esto al móvil (10 min)",
                     app.capture_text, 0, "Ya lo enseñé", NULL, 0,
                     NULL))
        return;
    if (!text_dialog("Pega la respuesta del móvil", "", 1, "Vincular",
                     response, sizeof(response), NULL))
        return;
    app.busy = 1;
    if (nl_client_link_accept_text(app.dir->value(), response) == 0) {
        set_status("Vinculado: sondeando la foto de contactos");
        app.busy = 0;
        do_poll();
    } else {
        set_status("Respuesta no válida o caducada");
        app.busy = 0;
    }
    memset(response, 0, sizeof(response));
}

void on_devices(Fl_Widget *, void *)
{
    char *argv[] = {(char *)"nexus-lite", (char *)"devices",
                    (char *)app.dir->value(), NULL};
    char *whoami[] = {(char *)"nexus-lite", (char *)"whoami",
                      (char *)app.dir->value(), NULL};
    if (!nl_client_unlocked() || app.busy) return;
    capture_command(3, whoami);
    /* La segunda captura se añade a la primera sin resetear. */
    app.capture = 1;
    run_command(3, argv);
    app.capture = 0;
    text_dialog("Cuenta y dispositivos", app.capture_text, 0,
                "Cerrar", NULL, 0, NULL);
}

void quit_timeout(void *)
{
    if (app.window != NULL) app.window->hide();
}

} // namespace

int main(int argc, char **argv)
{
    int smoke_quit = 0;
    int i;
    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--selftest") == 0) {
            /* Sin ventana: para CI sin pantalla. Comprueba k
             * FLTK i la libreria cliente enlazan i responden. */
            printf("nexus-lite-gui selftest fltk %.3f\n",
                   Fl::version());
            return nl_client_unlocked() == 0 ? 0 : 1;
        }
        if (strcmp(argv[i], "--smoke-quit") == 0) smoke_quit = 1;
    }

    memset(&app, 0, sizeof(app));
    nl_client_set_sink(sink, NULL);
    Fl::scheme("gtk+");

    app.window = new Fl_Window(800, 600, "Nexus Lite");
    app.dir = new Fl_Input(70, 10, 220, 24, "Carpeta:");
    app.dir->value(argc > 1 && argv[1][0] != '-'
                       ? argv[1]
                       : "nexus-lite-data");
    app.password = new Fl_Secret_Input(380, 10, 180, 24, "Contraseña:");
    Fl_Button *unlock = new Fl_Button(570, 10, 100, 24, "Desbloquear");
    Fl_Button *lock = new Fl_Button(680, 10, 100, 24, "Bloquear");
    app.alias = new Fl_Input(70, 40, 150, 24, "Alias:");
    app.relay = new Fl_Input(300, 40, 260, 24, "Relé:");
    app.relay->value("relay:relay.example:47110");
    Fl_Button *create = new Fl_Button(570, 40, 210, 24,
                                      "Crear identidad nueva");
    app.contacts = new Fl_Browser(10, 74, 190, 430);
    app.conversation = new Fl_Text_Buffer();
    app.display = new Fl_Text_Display(210, 74, 580, 430);
    app.display->buffer(app.conversation);
    app.display->wrap_mode(Fl_Text_Display::WRAP_AT_BOUNDS, 0);
    app.message = new Fl_Input(210, 512, 470, 28);
    Fl_Button *send = new Fl_Button(690, 512, 100, 28, "Enviar");
    Fl_Button *poll = new Fl_Button(10, 512, 90, 28, "Sondear");
    Fl_Button *card = new Fl_Button(10, 548, 90, 28, "Mi tarjeta");
    Fl_Button *add = new Fl_Button(110, 548, 110, 28, "Añadir contacto");
    Fl_Button *link = new Fl_Button(230, 548, 110, 28, "Vincular");
    Fl_Button *devices = new Fl_Button(350, 548, 110, 28, "Dispositivos");
    app.status = new Fl_Box(470, 548, 320, 28, "Bloqueado");
    app.status->align(FL_ALIGN_LEFT | FL_ALIGN_INSIDE);
    app.window->end();
    app.window->resizable(app.display);
    app.window->size_range(640, 480);

    unlock->callback(on_unlock, NULL);
    lock->callback(on_lock, NULL);
    create->callback(on_create, NULL);
    send->callback(on_send, NULL);
    app.message->callback(on_send, NULL);
    app.message->when(FL_WHEN_ENTER_KEY_ALWAYS);
    poll->callback(on_poll_button, NULL);
    card->callback(on_card, NULL);
    add->callback(on_add_contact, NULL);
    link->callback(on_link, NULL);
    devices->callback(on_devices, NULL);

    app.window->show();
    Fl::add_timeout(kPollSeconds, poll_timer, NULL);
    if (smoke_quit) Fl::add_timeout(0.5, quit_timeout, NULL);
    return Fl::run();
}
