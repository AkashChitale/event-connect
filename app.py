import os
from cs50 import SQL
from flask import Flask, redirect, render_template, request, session
from flask_session import Session
from werkzeug.security import check_password_hash, generate_password_hash
from datetime import datetime
from helpers import apology, login_required, admin_required, is_valid_email, is_valid_time, is_valid_date

# Configure application
app = Flask(__name__)

# Configure session to use filesystem (instead of signed cookies)
app.config["SESSION_PERMANENT"] = False
app.config["SESSION_TYPE"] = "filesystem"
Session(app)

db = SQL("sqlite:///project.db")


@app.route("/")
@login_required
def index():
    user_id = session["user_id"]
    name = db.execute("SELECT username FROM Users WHERE id = ?", user_id)[0]["username"]

    return render_template("index.html", name=name)


@app.route("/admin")
@admin_required
def admin_index():
    admin_id = session["admin_id"]
    name = db.execute("SELECT username FROM Admin WHERE id = ?", admin_id)[0]["username"]

    return render_template("admin_index.html", name=name)


@app.after_request
def after_request(response):
    """Ensure responses aren't cached"""
    response.headers["Cache-Control"] = "no-cache, no-store, must-revalidate"
    response.headers["Expires"] = 0
    response.headers["Pragma"] = "no-cache"
    return response


@app.route("/login", methods=["GET", "POST"])
def login():
    """Log user in"""

    session.clear()

    # User reached route via POST (as by submitting a form via POST)
    if request.method == "POST":
        # Ensure username was submitted
        if not request.form.get("username"):
            return apology("must provide username", 403)

        # Ensure password was submitted
        elif not request.form.get("password"):
            return apology("must provide password", 403)

        # Query database for username
        rows = db.execute("SELECT * FROM users WHERE username = ?", request.form.get("username"))

        # Ensure username exists and password is correct
        if len(rows) != 1 or not check_password_hash(rows[0]["password"], request.form.get("password")):
            return apology("invalid username and/or password", 403)

        # Remember which user has logged in
        session["user_id"] = rows[0]["id"]

        # Redirect user to home page
        return redirect("/")

    # User reached route via GET (as by clicking a link or via redirect)
    else:
        return render_template("login.html")


@app.route("/admin_login", methods=["GET", "POST"])
def admin_login():
    """Admin Login"""
    session.clear()

    if request.method == "POST":
        if not request.form.get("admin_name"):
            return apology("must provide username", 403)

        # Ensure password was submitted
        elif not request.form.get("password"):
            return apology("must provide password", 403)

        # Query database for username
        rows = db.execute("SELECT * FROM Admin WHERE username = ?", request.form.get("admin_name"))

        # Ensure username exists and password is correct
        if len(rows) != 1 or not check_password_hash(rows[0]["password"], request.form.get("password")):
            return apology("invalid username and/or password", 403)

        # Remember which user has logged in
        session["admin_id"] = rows[0]["id"]

        # Redirect user to home page
        return redirect("/admin")

    else:
        return render_template("admin_login.html")


@app.route("/logout")
def logout():
    """Log user out"""

    # Forget any user_id
    session.clear()

    # Redirect user to login form
    return redirect("/")


@app.route("/register", methods=["GET", "POST"])
def register():
    """Register user"""
    if request.method == "POST":
        username = request.form.get("username")
        email = request.form.get("email")
        if not username:
            return apology("Must Provide Username", 400)
        if not email:
            return apology("Must provide Email", 400)
        if not is_valid_email(email):
            return apology("Invalid email", 400)
        if not request.form.get("password"):
            return apology("Missing Password", 400)
        if request.form.get("confirmation") != request.form.get("password"):
            return apology("Password didn't match", 400)
        hashed_password = generate_password_hash(request.form.get("password"))
        try:
            db.execute("INSERT INTO Users (username, password, email) VALUES (?, ?, ?)",
                       username, hashed_password, email)
        except ValueError:
            return apology("Username already taken", 400)
        return render_template("login.html")
    else:
        return render_template("register.html")


@app.route("/admin/password", methods=["GET", "POST"])
@admin_required
def admin_password():
    if request.method == "POST":
        old = request.form.get("admin_old_password")
        new = request.form.get("admin_new_password")
        confirm = request.form.get("admin_new_password_confirmation")
        if not old:
            return apology("Missing Old Password", 400)
        if not new:
            return apology("Missing New password", 400)
        if not confirm:
            return apology("Missing Confirmation", 400)
        hash_new = generate_password_hash(new)
        admin_id = session["admin_id"]
        old_pass = db.execute("SELECT password FROM Admin WHERE id = ?", admin_id)
        if not check_password_hash(old_pass[0]["password"], old):
            return apology("Wrong Password", 400)
        if confirm != new:
            return apology("Password didn't match", 400)
        db.execute("Update Admin SET password = ? WHERE id = ?", hash_new, admin_id)

        return redirect("/admin_login")
    else:
        return render_template("admin_password.html")


@app.route("/password", methods=["GET", "POST"])
@login_required
def password():
    if request.method == "POST":
        old = request.form.get("old_password")
        new = request.form.get("new_password")
        confirm = request.form.get("new_password_confirmation")
        if not old:
            return apology("Missing Old Password", 400)
        if not new:
            return apology("Missing New password", 400)
        if not confirm:
            return apology("Missing Confirmation", 400)
        hash_new = generate_password_hash(new)
        user_id = session["user_id"]
        old_pass = db.execute("SELECT password FROM Users WHERE id = ?", user_id)
        if not check_password_hash(old_pass[0]["password"], old):
            return apology("Wrong Password", 400)
        if confirm != new:
            return apology("Password didn't match", 400)
        db.execute("Update Users SET password = ? WHERE id = ?", hash_new, user_id)

        return redirect("/login")
    else:
        return render_template("password.html")


@app.route("/admin/events", methods=["POST", "GET"])
@admin_required
def manage_events():
    if request.method == "POST":
        event_name = request.form.get("event_name")
        description = request.form.get("description")
        category = request.form.get("category")
        start_date = request.form.get("start_date")
        end_date = request.form.get("end_date")
        start_time = request.form.get("start_time")
        end_time = request.form.get("end_time")
        venue = request.form.get("venue")

        if not (event_name and description and category and start_date and end_date and start_time and end_time and venue):
            return apology("something missing in form", 400)
        try:
            category = int(category)
        except ValueError:
            return apology("Wrong Category", 400)
        if category > 6 or category < 1:
            return apology("Wrong Category", 400)
        try:
            venue = int(venue)
        except ValueError:
            return apology("Wrong Venue", 400)
        if venue > 6 or venue < 1:
            return apology("Wrong Venue", 400)
        if not is_valid_date(start_date) or not is_valid_date(end_date):
            return apology("Wrong Date", 400)
        if not is_valid_time(start_time) or not is_valid_time(end_time):
            return apology("Wrong Time", 400)
        start_date_obj = datetime.strptime(start_date, '%Y-%m-%d')
        end_date_obj = datetime.strptime(end_date, '%Y-%m-%d')

        if end_date_obj < start_date_obj:
            return apology("End date should be after start date", 400)

        start_time_obj = datetime.strptime(start_time, '%H:%M')
        end_time_obj = datetime.strptime(end_time, '%H:%M')

        if end_time_obj < start_time_obj:
            return apology("End time should be after start time", 400)

        print(event_name, description, category, venue, start_date, end_date, start_time, end_time)
        try:
            db.execute("INSERT INTO Events (EventName, Description, CategoryID, VenueID, StartDate, EndDate, startTime, endTime) VALUES(?, ?, ?, ?, ?, ?, ?, ?)",
                       event_name, description, category, venue, start_date, end_date, start_time, end_time)
        except Exception as e:
            return apology("An error occurred while inserting data", 400)

        return redirect("/admin/events")
    else:
        events = db.execute(
            "SELECT EventName, Description, CategoryID, VenueID FROM Events WHERE StartDate > date('now')")
        categories = db.execute("SELECT * FROM EventCategories")
        venues = db.execute("SELECT * FROM Venues")
        return render_template("admin_manage_event.html", events=events, categories=categories, venues=venues)


@app.route("/events", methods=["GET", "POST"])
@login_required
def events():
    if request.method == "POST":
        return apology("not available", 400)
    else:
        events = db.execute(
            "SELECT EventID, EventName, Description, CategoryID, VenueID FROM Events WHERE StartDate > date('now')")
        categories = db.execute("SELECT * FROM EventCategories")
        venues = db.execute("SELECT * FROM Venues")
        return render_template("event.html", events=events, categories=categories, venues=venues)


@app.route("/event/register", methods=["GET", "POST"])
@login_required
def events_register():
    if request.method == "POST":
        user_id = session["user_id"]
        event_id = request.form.get("event_id")
        email = request.form.get("email")
        events = db.execute("SELECT EventID FROM Events WHERE StartDate > date('now')")
        try:
            event_id = int(event_id)
        except ValueError:
            return apology("Something Wrong", 400)

        if not email:
            return apology("missing email/event", 400)
        if not is_valid_email(email):
            return apology("invalid email", 400)
        present = False
        for event in events:
            if event["EventID"] == event_id:
                present = True
                break
        if not present:
            return apology("Event Unavailable", 404)
        register = db.execute(
            "SELECT RegistrationID FROM Registrations WHERE UserID = ? AND EventID = ?", user_id, event_id)
        if register:
            return apology("already registered", 400)

        try:
            db.execute(
                "INSERT INTO Registrations (UserID, EventID, ContactEmail) VALUES (?, ?, ?)", user_id, event_id, email)
            return redirect("/my+events")
        except Exception as e:
            return apology("An error occured while registering", 400)

    else:
        user_id = session["user_id"]
        eventID = request.args.get('eventID', default=0, type=int)
        events = db.execute("SELECT EventID FROM Events WHERE StartDate > date('now')")
        present = False
        for event in events:
            if event["EventID"] == eventID:
                present = True
                break
        if not present:
            return apology("Not found", 404)
        userEmail = db.execute("SELECT email FROM Users WHERE id=?", user_id)
        event = db.execute("SELECT * FROM Events WHERE EventID =?", eventID)
        venueID = event[0]['VenueID']
        venue = db.execute("SELECT * FROM Venues WHERE VenueID =?", venueID)
        return render_template("event_registration.html", eventID=eventID, userEmail=userEmail, event=event, venue=venue)


@app.route("/my+events", methods=["GET", "POST"])
@login_required
def my():
    if request.method == "POST":
        return apology("Not Available", 400)
    else:
        user_id = session["user_id"]
        user_events = db.execute("SELECT Events.EventName, Events.Description, Events.StartDate, Events.EndDate, Events.startTime, Events.endTime, Venues.VenueName FROM Events JOIN Registrations ON Events.EventID = Registrations.EventID JOIN Venues ON Events.VenueID = Venues.VenueID WHERE Registrations.UserID = ? AND Events.StartDate > date('now')", user_id)

        return render_template("myEvents.html", events=user_events)


@app.route("/history", methods=["GET"])
@login_required
def history():
    user_id = session["user_id"]
    user_events = db.execute("SELECT Events.EventName, Events.StartDate, Events.EndDate, Events.startTime, Events.endTime, Venues.VenueName, Registrations.RegistrationDate FROM Events JOIN Registrations ON Events.EventID = Registrations.EventID JOIN Venues ON Events.VenueID = Venues.VenueID WHERE Registrations.UserID = ? AND Events.Enddate < date('now')", user_id)

    return render_template("history.html", events=user_events)


@app.route("/admin/registrations", methods=["GET", "POST"])
@admin_required
def manage_registrations():

    events = db.execute("SELECT * FROM Events WHERE StartDate > date('now')")
    selected_event = None
    if request.method == 'POST':
        try:
            selected_event_id = int(request.form.get('event_id'))
        except ValueError:
            return apology("Invalid eventid", 400)
        found = False
        for event in events:
            if event["EventID"] == selected_event_id:
                found = True
                selected_event = event["EventName"]
                break

        if not found:
            return apology("Incorrect Input", 400)

        registrations = db.execute(
            "SELECT RegistrationID, username, EventID, RegistrationDate, ContactEmail FROM Registrations JOIN Users ON Users.id = Registrations.UserID WHERE EventID = ?", selected_event_id)
    else:
        registrations = []

    return render_template('admin_manage_registrations.html', events=events, registrations=registrations, selected_event=selected_event)
